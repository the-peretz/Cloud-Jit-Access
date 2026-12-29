import logging

from src.core import config as core_config
from src.core.config import configured_permission_names
from src.core.provider_catalog import GROUP_OPTION_PREFIX, group_members, top_level_choices
from src.core.provider_registry import enabled_providers
from src.handlers.modals import build_error_modal, build_loading_modal, update_or_log_benign

logger = logging.getLogger(__name__)

#: Worst case of ONE bounded config read: the ack-path client's connect (0.5 s)
#: plus read (1.0 s) timeouts, with no botocore retry. Mirrors
#: ``src.security.deadline.ack_client_config``, which this module already reaches
#: transitively through ``src.handlers.modals``; the constant is kept literal so
#: the budget arithmetic reads at this call site.
CONFIG_READ_WORST_CASE_SECONDS = 0.5 + 1.0


#: The providers whose permission vocabulary lives in the config table, and
#: which therefore flow through the general request path. Membership here is
#: what ``build_request_access_modal`` filters on.
#:
#: **GITHUB IS DELIBERATELY NOT A MEMBER.** Task 21's boundary rests on this
#: list: a value that reaches ``modals``'s general submit path is carried into
#: ``build_provisional`` and refused by ``core.requests.create_request``,
#: because a github row in the general table is one that path "can neither
#: execute nor revoke". GitHub is offered to the requester through
#: ``GITHUB_SYSTEM_OPTION`` below, which the modal appends AFTER the
#: vocabulary filter and which ``modals.handle_system_select_submission``
#: routes to the authority before any general-path work happens.
def system_options() -> list[dict]:
    return [
        {"text": {"type": "plain_text", "text": label}, "value": value}
        for value, label in top_level_choices(enabled_providers())
    ]


#: The user-visible GitHub option. Kept OUT of ``SYSTEM_OPTIONS`` so that no
#: existing iteration of that list -- here or in any later caller -- can pick
#: github up by accident and carry it into the general path.
#:
#: It is also exempt from the ``configured_permission_names`` filter, and must
#: be: GitHub's five roles are the built-in repository roles from
#: ``github_jit.models.ROLE_ORDER``, not a configured vocabulary, so the
#: filter would find nothing and drop the option every time.
GITHUB_SYSTEM_OPTION = {"text": {"type": "plain_text", "text": "GitHub"}, "value": "github"}


def _github_enabled() -> bool:
    """Offer repository access only on the configured boundary with live intake."""
    import os

    if not os.environ.get("GITHUB_CATALOG_TABLE"):
        return False
    from src.handlers import github_jit
    from src.security.web_github import accepting_requests

    return github_jit.SUBMIT_SEAM_BOUND and accepting_requests()


class ProviderVocabularyUnavailable(Exception):
    """The permission-vocabulary config read failed -- providers are UNKNOWN,
    not known-empty.

    Raised by ``build_request_access_modal`` instead of letting
    ``configured_permission_names``'s own fail-soft ``set()`` stand in for a
    real read failure. Collapsing "the config table could not be read right
    now" into the same ``set()`` this module already treats as "genuinely
    nothing configured" would make a transient DynamoDB/credentials outage
    present to the requester as a definitive "not configured, contact an
    admin" -- a false claim about configuration state rather than an honest
    report of an infrastructure hiccup. Callers must catch this and show
    retry-flavored copy, distinct from the ``None`` (genuinely empty) case.
    """

    user_message = "Couldn't load the cloud provider list just now — please try again in a moment."


class RequestBudgetExhausted(ProviderVocabularyUnavailable):
    """The handler deadline cannot cover another config read, or is spent.

    A subclass of :class:`ProviderVocabularyUnavailable` because the consequence
    is the same: the providers are UNKNOWN, not known-empty, so the requester
    gets retry copy and never the "no providers configured" modal.
    """

    user_message = "Couldn't load the access request form in time — please try again in a moment."


def build_kwargs(*, deadline=None, resource_factory=None) -> dict:
    """Only the arguments actually supplied, so a caller that passes neither
    calls :func:`build_request_access_modal` exactly as it always has."""
    kwargs = {}
    if deadline is not None:
        kwargs["deadline"] = deadline
    if resource_factory is not None:
        kwargs["resource_factory"] = resource_factory
    return kwargs


def _budgeted_config_reader(*, resource_factory, deadline):
    """Reads one config key at a time, each memoised for this build.

    Memoising shares the ``available_permissions`` fallback between providers.
    Before a read starts, the deadline must cover its worst case; otherwise the
    read is skipped and the build aborts, so no optional call starts after
    expiry.

    ``resource_factory`` is resolved on the FIRST read, not when the build
    starts: the caller opens the placeholder modal before the build, and a cold
    DynamoDB resource construction must not run inside the trigger_id window.
    """
    cache: dict = {}
    resource: list = []

    def read(key):
        if key in cache:
            return cache[key]
        if deadline is not None and not deadline.allows(CONFIG_READ_WORST_CASE_SECONDS):
            raise RequestBudgetExhausted(f"Deadline cannot cover a config read of {key}")
        kwargs = {}
        if resource_factory is not None:
            if not resource:
                resource.append(resource_factory())
            kwargs["dynamodb_resource"] = resource[0]
        cache[key] = core_config.get_config_value(key, **kwargs)
        return cache[key]

    return read


def build_request_access_modal(*, deadline=None, resource_factory=None) -> dict | None:
    """The initial "pick a cloud provider" modal, or ``None`` when NOTHING
    would be offerable.

    Each option is omitted when its permission vocabulary --
    ``configured_permission_names``, the SAME config-key map (with the
    ``available_permissions`` fallback) that
    ``modals._get_configured_permissions`` reads for the next screen's
    permission dropdown -- is empty. A provider whose vocabulary is empty
    would let a requester pick it here only to dead-end on the next modal, so
    it never appears in the first place. This is a config read only, never an
    account scan, but it is NOT free: up to 4 sequential ``get_config_value``
    calls in the worst case today (tencent 1 + aws 1 + alicloud 2, since
    alicloud's primary key is empty and falls through to the shared
    ``available_permissions`` read). Not memoized further because
    ``get_config_value`` itself already short-circuits the fallback read
    whenever the provider's own key yields names, and a per-build cache of
    the generic fallback would save at most 2 of the 4 reads for a cost the
    brief did not ask for.

    **This no longer races the ``trigger_id``.** Both callers
    (``handle_cloudaccess_command`` and ``src.handlers.home``'s
    ``handle_home_request_access``) call ``views_open`` on a placeholder
    modal BEFORE invoking this function, spending the ``trigger_id`` while
    it is fresh; this builder's result is then swapped in via
    ``views.update`` (keyed on ``view_id``, which carries no expiry). See
    ``src/handlers/modals.py``'s ``build_loading_modal``/``build_error_modal``/
    ``update_or_log_benign`` and Troubleshooting.md's 2026-09-16 entry for
    the incident this fixed.

    Returns ``None``, rather than a modal with an empty ``options`` array,
    when every provider is GENUINELY empty (the config table was read
    successfully and simply has no vocabulary for it) -- Slack rejects a
    ``static_select`` with no options outright, so opening one in that state
    is not a degraded modal, it is a broken one. Both callers treat ``None``
    as "update the already-open placeholder into an explanatory error modal"
    rather than opening (or leaving open) anything real.

    Raises :class:`ProviderVocabularyUnavailable` instead of returning
    ``None`` when a provider's config read raised -- see that exception's
    docstring for why this must not be silently folded into the empty case.
    Reading ``fail_soft=False`` short-circuits on the FIRST provider whose
    read fails, which is correct (an unreachable config table makes every
    remaining provider's vocabulary just as unknowable) and, as a side
    effect, means the failure path does FEWER reads than the success path,
    never more.

    ``resource_factory`` (zero-argument, returns a DynamoDB resource) routes the
    reads to the caller's resource, built lazily on the first read. ``deadline``
    gates each read on its worst case; when the budget cannot cover one,
    :class:`RequestBudgetExhausted` is raised and no further read starts.
    """
    read = _budgeted_config_reader(resource_factory=resource_factory, deadline=deadline)

    def has_vocabulary(value: str) -> bool:
        if value.startswith(GROUP_OPTION_PREFIX):
            return any(
                configured_permission_names(member.id, fail_soft=False, read_config=read)
                for member in group_members(enabled_providers(), value)
            )
        return bool(configured_permission_names(value, fail_soft=False, read_config=read))

    try:
        options = [option for option in system_options() if has_vocabulary(option["value"])]
    except RequestBudgetExhausted:
        raise
    except Exception as exc:
        raise ProviderVocabularyUnavailable("Could not read the configured permission vocabulary") from exc
    if _github_enabled():
        # Appended AFTER the vocabulary filter -- see GITHUB_SYSTEM_OPTION.
        options = [*options, GITHUB_SYSTEM_OPTION]
    if not options:
        return None
    return {
        "type": "modal",
        "callback_id": "system_select_modal",
        "title": {"type": "plain_text", "text": "Cloud Access Request"},
        "submit": {"type": "plain_text", "text": "Next"},
        "close": {"type": "plain_text", "text": "Cancel"},
        "blocks": [
            {
                "type": "input",
                "block_id": "system_block",
                "label": {"type": "plain_text", "text": "System"},
                "element": {
                    "type": "static_select",
                    "action_id": "system_select",
                    "placeholder": {"type": "plain_text", "text": "Select a cloud provider"},
                    "options": options,
                },
            }
        ],
    }


def handle_cloudaccess_command(ack, body, client, respond, *, deadline=None, resource_factory=None):
    ack()
    subcommand = body.get("text", "").strip().lower()
    if subcommand == "request":
        # Spend the trigger_id IMMEDIATELY, before the slow builder runs --
        # same race as App Home's "Request access" button
        # (src/handlers/home.py), and the same fix: open a placeholder here,
        # replace it with the real (or error) view via views.update once
        # ready. See build_request_access_modal's docstring for the up-to-4
        # sequential config reads this builder can take, and
        # docs.slack.dev/surfaces/modals.md for the ~3 second trigger_id
        # window and the prescribed loading-modal pattern. Deliberately NOT
        # wrapped in a try/except here: a views_open failure at this point
        # is the same unhandled-listener-exception shape this command had
        # before the fix (it never wrapped build_request_access_modal or the
        # original views_open call either).
        resp = client.views_open(trigger_id=body["trigger_id"], view=build_loading_modal())
        view_id = resp["view"]["id"]

        try:
            view = build_request_access_modal(**build_kwargs(deadline=deadline, resource_factory=resource_factory))
        except ProviderVocabularyUnavailable as exc:
            # A config read failed -- see ProviderVocabularyUnavailable's
            # docstring. This is DISTINCT from "no providers are configured"
            # below: a transient DynamoDB/credentials blip is not evidence of
            # missing configuration, and telling the requester to "contact an
            # admin" for what is actually an infrastructure hiccup would be a
            # false claim. The placeholder is already open, so the same
            # wording now replaces it in place -- no separate respond(), to
            # avoid double-notifying a requester already looking at the modal.
            logger.warning(
                "Could not build the request-access modal; permission vocabulary was unreadable",
                exc_info=True,
            )
            update_or_log_benign(client, view_id=view_id, view=build_error_modal(exc.user_message))
            return
        if view is None:
            # Every provider's permission vocabulary is empty -- see
            # build_request_access_modal's docstring. Opening a modal with an
            # empty static_select is rejected by Slack outright, so the
            # placeholder is instead updated into an explanatory error modal.
            update_or_log_benign(
                client,
                view_id=view_id,
                view=build_error_modal(
                    "No cloud providers are currently configured for access requests. "
                    "Contact an admin to get this set up."
                ),
            )
            return
        update_or_log_benign(client, view_id=view_id, view=view)
    else:
        respond(text="Unknown command. Usage: `/cloudaccess request`")
