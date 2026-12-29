"""The private credential broker's THREE entry points -- one per lane.

READ THIS FIRST: the three handlers below are the mechanism by which the
credential lane becomes unforgeable. They are not a convenience.

Lambda does not supply a trustworthy caller IAM identity inside an ordinary
event. ``event`` is entirely caller-shaped; ``context`` names the *invoked
function*, not the calling principal. So the lane cannot be read from the
payload and cannot be derived from the caller. What it CAN be derived from is
which function was deployed and invoked -- and that is decided by
``image_config.command`` in Terraform, one command per function, each naming
one of these three handlers:

    cloud-access-bot-github-broker-grant   -> grant_lambda_handler
    cloud-access-bot-github-broker-revoke  -> revoke_lambda_handler
    cloud-access-bot-github-broker-sync    -> sync_lambda_handler

Each of those functions has its own execution role, and exactly one worker
role holds ``lambda:InvokeFunction`` on it (github_jit.tf, pinned by set
equality in tests/terraform/test_github_jit.py). The grant worker cannot
invoke the revoke broker -- not because the revoke broker would refuse it,
but because AWS refuses the ``Invoke`` call.

WHY DEFINITION-TIME BINDING AND NOT A VALIDATED FIELD OR AN ENV VAR:

* A validated ``lane`` field still depends on somebody's comparison being
  right, and an attacker who can invoke the sync broker simply sends
  ``{"lane": "grant"}``.
* An env var (``BROKER_LANE=grant``) has a MISSING-VALUE failure mode: unset
  means a crash or, worse, a default. A default lane is a lane an attacker
  gets for free by causing a configuration error.
* Definition-time binding has NEITHER. ``_handle``'s ``lane`` is keyword-only
  with no default, the three handlers each pass one literal member, and
  neither this module nor ``broker.py`` ever performs a lookup that could
  yield a lane. That is asserted from the source (``ast``, not grep) in
  tests/github_jit/test_broker.py.

There is deliberately no generic ``lambda_handler`` in this module. A fourth
entry point would be a lane reachable from a function whose lane came from
somewhere -- and after the three above, there is nowhere left.

STATUS: the three functions ARE declared in github_jit.tf, gated behind
``var.flag_github_jit_workers_enabled`` like every other execution resource in
that file. Task 24 owns the final deployment wiring (image digests, the
rollout toggles); the handler, its roles, and its IAM are here and pinned.

WHAT THIS MODULE RETURNS TO ITS CALLER: a token on success, a structured
``{"outcome": "refused", "reason": "<fixed code>"}`` otherwise. A refusal
never carries a credential, never echoes caller data, and never quotes an
exception message.
"""

from __future__ import annotations

import logging
import os

logger = logging.getLogger()
logger.setLevel(logging.INFO)


def _build_broker():
    """Assemble the production wiring.

    A FUNCTION, not module-level state, and a fresh broker per invocation:
    the transport it builds anchors a worker deadline budget at construction
    (Task 12's ONE CLIENT PER WORKER INVOCATION rule), so a broker cached
    across invocations would hand later mints an already-expired budget.

    ``GITHUB_APPS`` and ``GITHUB_ORGANIZATIONS`` are SUBSCRIPTS, not
    ``.get()``: a missing App list must fail loudly at the first mint rather
    than resolve to ``None`` and produce a botocore error three frames away.
    Terraform sets both on all three functions' environments, and
    tests/terraform/test_github_jit.py scans this module's reads against those
    blocks so a variable added here and forgotten there fails the build.

    THE APP ID IS NOT A SECRET. The KEY is not here at all: only the ARN of
    the secret that holds it, one per organization. The legacy
    ``GITHUB_APP_ID`` / ``GITHUB_APP_PRIVATE_KEY_SECRET_ARN`` variables stayed
    set on the function for one release (rollback window) and were removed in
    contract release 1; nothing reads them.
    """
    import boto3

    from src.config import get_table_name
    from src.github_jit.authority_store import AuthorityStore
    from src.github_jit.broker import CredentialBroker
    from src.github_jit.config import GitHubJitConfig
    from src.github_jit.entitlement_store import EntitlementStore
    from src.github_jit.org_config import parse_apps, parse_organizations
    from src.security.policy_authority import PolicyAuthorityStore

    region = os.environ.get("AWS_REGION")
    organizations = parse_organizations(os.environ["GITHUB_ORGANIZATIONS"])
    return CredentialBroker(
        config=GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180),
        apps=parse_apps(os.environ["GITHUB_APPS"], organizations=organizations),
        organizations=organizations,
        secrets_client=boto3.client("secretsmanager", region_name=region),
        authority_store=AuthorityStore(
            table_name=get_table_name("github_authority"),
            # DEAD CONFIGURATION, AND DELIBERATELY SO -- do not "fix" IAM to
            # match it. ``AuthorityStore.__init__`` requires this argument, but
            # the broker never calls ``append_audit_event``: it reads durable
            # state and returns a token, and persists nothing at all (which is
            # what makes "no token reaches durable intent, a queue body or a
            # request record" provable rather than merely intended -- see
            # tests/github_jit/test_broker.py::
            # test_the_token_cache_is_process_local_and_never_durable).
            #
            # So NO broker role holds any grant on the audit table, and the
            # name here buys a boto3 Table handle that is constructed and never
            # used. A reader who notices the mismatch and adds a PutItem grant
            # would be widening the boundary to match dead code. Spec section 7's
            # "token issuance metadata" audit event is a DOCUMENTED DEFERRAL to
            # Tasks 17/18, which already hold audit-table writes -- see the
            # report's section 12.
            audit_table_name=get_table_name("github_authority_audit"),
            region_name=region,
        ),
        entitlement_store=EntitlementStore(
            table_name=get_table_name("github_entitlements"),
            region_name=region,
        ),
        policy_store=PolicyAuthorityStore(
            table_name=os.environ["POLICY_AUTHORITY_TABLE"],
            region_name=region,
        ),
    )


def _handle(event, context, *, lane):
    """The shared body. ``lane`` is KEYWORD-ONLY WITH NO DEFAULT.

    That signature is the enforcement point: there is no value ``lane`` can
    fall back to, so there is no lane a misconfiguration or a crafted event
    can produce. The three callers below each supply one literal member.

    Only IDENTIFIERS are read from the event -- ``intent_id`` for the grant
    lane, ``entitlement_key`` for the revoke lane, and an allow-listed
    ``organization_id`` selector for sync. Every
    value that ends up in the token's scope (repository, installation,
    permissions) is read from durable state inside the broker. An event
    carrying ``repository_id`` or ``installation_id`` is not rejected; it is
    simply never consulted, which is why the substitution test asserts on the
    request the client actually built.
    """
    from src.github_jit.broker import BrokerRefused

    try:
        # ``_build_broker()`` runs FIRST: on a cold start it does a
        # function-local boto3 import, builds a Secrets Manager client and
        # the DynamoDB stores -- 0.5-2s that is part of THIS invocation's
        # remaining time. Reading the getter before this call would anchor
        # ``remaining_invocation_seconds`` too early, overstating what is
        # left by however long the factory took, and eating into
        # ``mint()``'s own reserve for the (sync-only) capability lookup.
        broker = _build_broker()

        # ``context`` names the INVOKED FUNCTION and reports how much of ITS
        # OWN invocation remains -- neither is caller data, so reading
        # ``get_remaining_time_in_millis`` here does not weaken "nothing
        # about the caller can be learned from it". Some test doubles for
        # `context` omit the method entirely, so its absence falls back to
        # the broker's own configured worker timeout rather than being
        # treated as "no time left".
        #
        # THE GETTER IS UNTRUSTED: a raising implementation, or one returning
        # a non-numeric value, must fall back exactly like absence -- never
        # crash this handler and never be read as "no time left". ``mint()``
        # applies its own, independent validation on the value that reaches
        # it (``_validated_remaining_seconds``), so this is belt-and-braces,
        # not the only guard; but a raise from the getter itself happens
        # BEFORE that validation could ever run, so it must be caught here.
        remaining_time_getter = getattr(context, "get_remaining_time_in_millis", None)
        remaining_invocation_seconds = None
        if callable(remaining_time_getter):
            try:
                millis = remaining_time_getter()
            except Exception:  # noqa: BLE001 -- any getter failure is exactly "no source", never a crash
                millis = None
            if isinstance(millis, (int, float)) and not isinstance(millis, bool):
                remaining_invocation_seconds = millis / 1000.0
        del context  # nothing else about the caller can be learned from it

        issued = broker.mint(
            lane=lane,
            # Identifiers only. A missing one produces the lane's own refusal
            # inside the broker rather than a KeyError here, so an empty
            # event is a clean structured refusal.
            intent_id=event.get("intent_id") if isinstance(event, dict) else None,
            entitlement_key=event.get("entitlement_key") if isinstance(event, dict) else None,
            # Read for the SYNC lane only (the broker ignores it elsewhere),
            # and only as a selector: the broker requires a string on its
            # allow-list and takes the installation from protected storage.
            organization_id=event.get("organization_id") if isinstance(event, dict) else None,
            remaining_invocation_seconds=remaining_invocation_seconds,
        )
    except BrokerRefused as refused:
        # .reason, never str(exc). BrokerRefused's message is the same fixed
        # code by construction, but this stays explicit so a future message
        # change cannot start leaking through this line.
        logger.warning("github_jit.broker.refused lane=%s reason=%s", lane.value, refused.reason)
        return {"outcome": "refused", "reason": refused.reason}

    logger.info(
        "github_jit.broker.issued lane=%s installation=%s expires_at=%s",
        lane.value,
        issued.installation_id,
        issued.expires_at.isoformat(),
    )
    return {
        "outcome": "issued",
        # The credential goes to the WORKER that invoked this function, over
        # the synchronous Lambda invoke response -- never into a queue body, a
        # DynamoDB item, or a public response. Nothing in this module writes
        # it anywhere, and nothing logs it.
        "token": issued.token,
        "expires_at": issued.expires_at.isoformat(),
        "installation_id": issued.installation_id,
        "repository_ids": list(issued.repository_ids) if issued.repository_ids is not None else None,
        "permissions": dict(issued.permissions),
        # The INSTALLATION's grant, distinct from the lane's minted scope
        # above. None on every lane but sync, and on a sync whose lookup
        # failed -- both read as "not writable" downstream.
        "installation_permissions": (
            dict(issued.installation_permissions) if issued.installation_permissions is not None else None
        ),
    }


def grant_lambda_handler(event, context):
    """``cloud-access-bot-github-broker-grant``. Invocable only by
    ``github_grant_worker_exec``."""
    from src.github_jit.broker import Lane

    return _handle(event, context, lane=Lane.GRANT)


def revoke_lambda_handler(event, context):
    """``cloud-access-bot-github-broker-revoke``. Invocable only by
    ``github_revoke_worker_exec``.

    Its own function, its own role, and its own reserved concurrency, so a
    flood of grants cannot starve cleanup (spec section 3: "Reconciliation
    and credential issuance must remain available during grant overload")."""
    from src.github_jit.broker import Lane

    return _handle(event, context, lane=Lane.REVOKE)


def sync_lambda_handler(event, context):
    """``cloud-access-bot-github-broker-sync``. Invocable only by
    ``github_sync_exec``. Mints READ-ONLY tokens (spec section 5)."""
    from src.github_jit.broker import Lane

    return _handle(event, context, lane=Lane.SYNC)
