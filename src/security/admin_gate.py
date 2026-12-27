"""The shared administrator guard, as a LEAF module.

WHY THIS IS ITS OWN FILE, AND WHY IT IMPORTS NOTHING FIRST-PARTY.

``require_admin`` began life inside ``src/security/admin_authoring.py``, where
the ruleset PUT uses it. ``97d24e7`` then made it the shared guard for
``github_jit.authority.resolve_entitlement_review`` -- correctly: the privileged
escape hatch recorded its approver and never checked it, and this is the
roster whose absence was the stated reason that gap stayed open.

But importing the guard dragged the whole AUTHORING module in with it, and
``admin_authoring`` reaches ``core.audit`` (the ``ruleset.updated`` row) and,
through ``security.web_ingress``, ``core.oauth_store``. The GitHub AUTHORITY
Lambda therefore acquired four table variables in its import closure --
``AUDIT_LOG_TABLE``, ``OAUTH_CLIENTS_TABLE``, ``OAUTH_FLOWS_TABLE``,
``OAUTH_TOKENS_TABLE`` -- that ``github_jit.tf`` does not set on it.
``test_the_authority_environment_covers_every_variable_its_code_reads`` failed,
correctly: a function must set every variable its code can reach, because
``get_table_name`` does not raise on a missing one, it silently returns a
DEFAULT table name. The runtime symptom is an authority that refuses every
request while claiming the intent does not exist.

MAKING THE IMPORT LAZY WOULD NOT HAVE FIXED IT, and that is worth recording
because it is the obvious move. ``_first_party_imports`` walks the WHOLE AST
deliberately -- ``app_github_authority.py`` does nearly all of its importing
inside functions, so a module-level-only walk would find nearly nothing. A
function-local import is still an edge. The only way to sever a closure is for
the imported module not to reach the offending code AT ALL, which is what a
leaf module is.

THE ALTERNATIVE WAS SETTING THE FOUR VARIABLES ON THE AUTHORITY FUNCTION, and
it was rejected on the merits rather than for convenience. ``require_admin``
is pure -- it reads fields off an already-authenticated identity and raises;
it performs no I/O and touches no table. The authority has no legitimate
business with the OAuth token tables or the audit log, and giving it those
variables would invite giving it the IAM grants to match, which is a real
widening of a signing boundary to satisfy a test.

SO THIS MODULE IMPORTS NOTHING FROM ``src.`` -- that is its entire contract,
and ``test_the_admin_gate_stays_a_leaf`` pins it. Anything added here that
reaches a store puts those tables back into the authority's closure.
"""

from __future__ import annotations

from typing import Any

#: The API-key scope that authorizes AUTHORING platform configuration.
#:
#: SPELLED AS A LITERAL HERE, not imported from ``src.api.keys`` where the
#: grantable set lives, because this module's entire contract is that it
#: imports nothing first-party -- see the module docstring, and
#: ``test_the_admin_gate_stays_a_leaf`` which pins it. Importing
#: ``src.api.keys`` would pull the API package into the GitHub authority
#: Lambda's closure, which is the exact regression the leaf rule exists to
#: prevent.
#:
#: TWO LITERALS IN TWO FILES DRIFT, so the agreement is pinned by a test
#: (``test_the_gate_and_the_key_scopes_agree_on_the_literal``) rather than left
#: to review. That is the cost of the leaf property, paid explicitly.
CONFIG_WRITE_SCOPE = "config:write"

_API_KEY_ACTOR_TYPE = "api_key"
_AUTHORING_ACTOR_TYPES = ("user", "oauth_user", _API_KEY_ACTOR_TYPE)


class AdminWriteError(Exception):
    """Base for every refusal the admin-authoring surface raises.

    Lives here with :class:`AdminWriteRefused` so the two keep their
    relationship: ``admin_authoring`` re-exports both and derives
    :class:`~src.security.admin_authoring.ProjectionFailed` and
    :class:`~src.security.admin_authoring.AdminWriteConflict` from this base,
    so ``except AdminWriteError`` still catches every one of them.
    """


class AdminWriteRefused(AdminWriteError):
    """The caller may not author policy, or the body is not persistable.

    ONE CLASS FOR BOTH, with a ``code`` distinguishing them, because the
    caller-facing distinction is the code and not the type: the ingress maps
    ``forbidden`` to 403 and ``invalid_request`` to 400 off that field.

    Defined HERE rather than in ``admin_authoring`` so that a caller which
    needs only the guard -- ``github_jit.authority`` -- can catch what it
    raises without importing the authoring path. ``admin_authoring`` re-exports
    it, so every existing ``from src.security.admin_authoring import
    AdminWriteRefused`` keeps working and ``except`` clauses on either name
    catch the same class.
    """

    def __init__(self, message: str, *, code: str = "forbidden") -> None:
        super().__init__(message)
        self.code = code


def require_admin(identity: Any) -> str:
    """The authenticated administrator's email, or a refusal.

    ``identity`` is what ``web_ingress.authenticate_human`` returned -- it is
    never a claim from the request body, which is the property that makes the
    recorded ``updated_by`` trustworthy. This repo has shipped the
    alice/malice substitution bug before; the defence is that there is nothing
    in the body to substitute.

    ``identity is None`` is a ROUTING error, not a soft "not an admin": the
    boundary authenticates before dispatching, so a ``None`` reaching this
    function means an anonymous caller found a path to a privileged action. It
    is refused for the same reason and just as loudly.

    DUCK-TYPED ON PURPOSE (``getattr`` with a default, not an isinstance
    check). The two callers pass a ``WebIdentity``; keeping the check
    structural means this module needs no import to state its contract, which
    is what keeps it a leaf. Every attribute defaults to the REFUSING value,
    so an object missing a field is denied rather than admitted.
    """
    if identity is None:
        raise AdminWriteRefused("policy authoring requires an authenticated session")

    actor_type = getattr(identity, "actor_type", "") or ""
    if actor_type not in _AUTHORING_ACTOR_TYPES:
        # AN ALLOWLIST, NOT A DENYLIST, so a future actor type is refused by
        # default rather than inheriting whichever branch below happens to
        # match its field shape. A ``scim_token`` identity, for instance, has
        # no business authoring policy and must not reach the api_key branch
        # merely because it is not an ``oauth_user``.
        raise AdminWriteRefused("this credential type cannot manage access rules")

    # THE TWO PERMISSIONS, SPLIT -- and this split is the reason this function
    # was rewritten. The previous version demanded ``is_admin`` of every
    # caller, and ``is_admin`` for an api_key means exactly ``approvals:write``
    # (``principal_from_key_record``). That conflated "may approve requests"
    # with "may rewrite the policy those approvals are judged against", which
    # is precisely the widening the comment on the first-party check below
    # warns about -- so the api_key branch requires an explicit scope instead.
    if actor_type == _API_KEY_ACTOR_TYPE:
        # NOT ``is_admin``, DELIBERATELY. An admin API key (one holding
        # ``approvals:write``) is refused here unless it ALSO holds
        # ``config:write``. Requiring ``is_admin`` in addition would make the
        # authoring capability unreachable except as a strict superset of the
        # approval one, which is the opposite of treating them as distinct
        # permissions: a key issued solely to manage configuration should not
        # have to be able to approve requests as well.
        if CONFIG_WRITE_SCOPE not in (getattr(identity, "scopes", ()) or ()):
            raise AdminWriteRefused(
                f"policy authoring requires the {CONFIG_WRITE_SCOPE} scope",
            )
    elif not getattr(identity, "is_admin", False):
        # THE HUMAN BRANCH, UNCHANGED. A console admin's scopes are computed
        # from the admin allowlist per request and never include
        # ``config:write`` -- keys are the only thing scopes are granted on --
        # so requiring the scope here too would lock every administrator out
        # of the console. ``is_admin`` remains the human authority.
        raise AdminWriteRefused("policy authoring requires an administrator")

    # An agent-marked session is demoted to is_admin=False by the principal
    # factory, so this is belt-and-braces rather than the only check -- but the
    # design excludes agent credentials from authoring entirely, and a second
    # explicit refusal costs nothing next to a silent one. It is checked for
    # BOTH branches: an api_key no longer passes through the ``is_admin`` gate
    # that used to make this redundant for it.
    if getattr(identity, "agent_context", False):
        raise AdminWriteRefused("an agent session may not author policy")
    # THE THIRD-PARTY CHECK, AND IT IS NOT REDUNDANT WITH is_admin.
    # ``_require_rules_admin_actor`` in the router this replaces refused a
    # non-first-party oauth_user SEPARATELY from the admin check, with its own
    # reason: "authoring the rules approvals are judged against is a larger
    # capability than approvals:write alone, so DCR/MCP oauth clients stay
    # excluded." Omitting it would WIDEN authoring to any third-party client
    # whose token happened to carry is_admin.
    #
    # It applies to api_keys too. A key record carries ``first_party`` and
    # ``principal_from_key_record`` defaults it to False, so a key minted
    # before the flag existed is refused rather than admitted -- fail closed,
    # and safe because key scopes are immutable, so no pre-existing key can
    # hold ``config:write`` in the first place.
    if not getattr(identity, "first_party", False):
        raise AdminWriteRefused("this credential type cannot manage access rules")
    email = getattr(identity, "email", "") or ""
    if not email:
        raise AdminWriteRefused("the authenticated session names no administrator")
    return email


def audit_actor_for(identity: Any, actor: str) -> tuple[str, dict]:
    """``(audit actor, extra audit details)`` for an authored change.

    WHICH CREDENTIAL ACTED, NOT ONLY WHO OWNS IT. ``ApiPrincipal.actor`` is
    documented as "key_id for keys, email for humans", and
    ``src/api/audit_identity.py`` records why that distinction was worth
    extracting: a trail naming only ``owner_email`` cannot tell TWO KEYS OWNED
    BY THE SAME PERSON apart. That defect was fixed once, on the general API.
    Now that an admin API key can author through the boundary, this path must
    not reintroduce it -- and the boundary does not run the general API's
    middleware, so it cannot reuse that helper.

    THE OWNER EMAIL IS DEMOTED, NOT DROPPED: for a key it moves into
    ``details.actor_email``, so the trail still answers "whose key was this".
    ``actor`` -- the value ``require_admin`` returned -- remains the document's
    ``updated_by``, because that field answers "who is accountable" and a key
    id is not a person.

    A HUMAN ROW IS BYTE-IDENTICAL to what it was before: the two values are
    equal, so no extra detail key is added and the actor is the email.

    LIVES IN THIS LEAF MODULE, spelled with ``getattr`` and no imports, for the
    same reason ``require_admin`` does -- both authoring modules need it, and
    putting it in either one would make the other import it sideways.
    """
    resolved = getattr(identity, "audit_actor", "") or actor
    if resolved != actor:
        return resolved, {"actor_email": actor}
    return resolved, {}


__all__ = [
    "CONFIG_WRITE_SCOPE",
    "AdminWriteError",
    "AdminWriteRefused",
    "audit_actor_for",
    "require_admin",
]
