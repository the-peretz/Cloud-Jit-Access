import logging

from src.handlers.commands import ProviderVocabularyUnavailable, build_kwargs, build_request_access_modal
from src.handlers.modals import build_error_modal, build_loading_modal, update_or_log_benign


logger = logging.getLogger(__name__)


def build_home_view(*, teams: bool = False) -> dict:
    github = "repository access or team membership" if teams else "repository access"
    return {
        "type": "home",
        "blocks": [
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        "*Cloud Access*\n"
                        "Temporary cloud access, without leaving Slack\n"
                        "Request access, wait for approval, and receive access details in one place."
                    ),
                },
                "accessory": {
                    "type": "button",
                    "action_id": "home_request_access",
                    "text": {"type": "plain_text", "text": "Request access"},
                    "style": "primary",
                    "value": "request_access",
                },
            },
            {"type": "divider"},
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        "*Supported systems*\n• Tencent Cloud\n• Alicloud\n• AWS\n"
                        f"• GitHub ({github}, for your own verified GitHub identity)"
                    ),
                },
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        "*Available Roles*\n"
                        "Available roles depend on the selected account and are shown "
                        "in the request form."
                    ),
                },
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "*How it works*\n1. Request access\n2. Wait for approval\n3. Receive access details in Slack",
                },
            },
        ],
    }


def handle_app_home_opened(event, client):
    if event.get("tab") != "home":
        return

    try:
        client.views_publish(user_id=event["user"], view=build_home_view())
    except Exception:
        logger.exception("Failed to publish App Home for user %s", event.get("user"))


def handle_home_request_access(ack, body, client, *, deadline=None, resource_factory=None):
    ack()

    # The WHOLE body -- the builder call included, restoring the try
    # coverage it had before build_request_access_modal became config-
    # dependent -- so any unexpected failure here (a raised
    # ProviderVocabularyUnavailable that somehow escapes the branch below, a
    # malformed body, a Slack client error) is caught and logged rather than
    # propagating out of a Bolt action handler post-ack.
    try:
        # Spend the trigger_id IMMEDIATELY, before the slow builder runs.
        # `build_request_access_modal` can take up to 4 sequential
        # get_config_value calls (see its docstring) against a trigger_id
        # that Slack invalidates ~3 seconds after it's issued -- on an
        # on-demand (non-warm) instance the builder alone can outlast that
        # window, and views_open then fails with `expired_trigger_id`
        # (confirmed against docs.slack.dev/surfaces/modals.md, which
        # prescribes exactly this open-a-placeholder-then-views.update
        # pattern for a modal whose content takes longer to assemble than
        # the trigger_id survives). A view_id has no such expiry, so
        # everything after this point is unhurried.
        resp = client.views_open(trigger_id=body["trigger_id"], view=build_loading_modal())
        view_id = resp["view"]["id"]

        try:
            view = build_request_access_modal(**build_kwargs(deadline=deadline, resource_factory=resource_factory))
        except ProviderVocabularyUnavailable as exc:
            # A config read failed -- see ProviderVocabularyUnavailable's
            # docstring. Distinct from "no providers are configured" below:
            # a transient DynamoDB/credentials blip is not evidence of
            # missing configuration. The placeholder is already open, so the
            # same user-facing wording now replaces it in place rather than
            # arriving as a separate ephemeral DM (no double-notify).
            logger.warning(
                "Could not build the request-access modal from App Home; permission vocabulary was unreadable",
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
    except Exception:
        logger.exception("Failed to open request modal from App Home")
