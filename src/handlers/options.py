import json
import logging
import time
from collections import Counter

from src.core.account_picker import (
    SLACK_OPTION_FIELD_MAX_LENGTH as SLACK_OPTION_FIELD_MAX_LENGTH,  # re-export
    SUGGESTION_OPTION_CAP,
    AccountOptionValidationError as _AccountOptionValidationError,
    ParsedProjection,
    ProjectionInvalid,
    build_account_option as _build_account_option,
    match_entries,
    options_from_entries,
    parse_projection,
    projection_key,
)
from src.core.flags import is_enabled
from src.security.deadline import Deadline, attempt_fits, deadline_from_context, is_retryable
from src.services.dynamo import (
    AccountSearchProgress,
    get_config_value,
    get_interaction_dynamodb,
    iter_provider_account_matches,
)
from src.services.revocation import (
    RoleCatalogValidationError,
    validate_account_role_catalog,
)

# Same-module literals on purpose: the flag-registry call-site scan resolves only same-module constants.
PROJECTION_FLAG = "slack.account_search_projection"
REFUSE_PERMANENT_ROLES_FLAG = "grants.refuse_permanent_roles"

logger = logging.getLogger(__name__)


def handle_repository_options(ack, body):
    """The GitHub repository external_select.

    A SEPARATE listener on a separate ``action_id`` rather than a branch
    inside ``handle_account_options``: the two read different stores (the
    published GitHub catalog vs. the accounts table), validate different
    things, and share nothing but the Slack option shape. A branch would have
    made the accounts path responsible for a store it must not touch.
    """
    from src.handlers import github_jit

    github_jit.handle_repository_options(ack, body)


def _now_us() -> int:
    return time.time_ns() // 1_000


def _read_projection(cloud_provider: str) -> tuple[str, ParsedProjection | None]:
    try:
        value = get_config_value(projection_key(cloud_provider), dynamodb_resource=get_interaction_dynamodb())
    except KeyError:
        # A Config item with no config_value: a malformed row, not a transport failure.
        return "fallback_invalid", None
    except Exception as error:
        # Non-retryable failures propagate, as on the bounded iterator path.
        if not is_retryable(error):
            raise
        return "fallback_error", None
    if value is None:
        return "fallback_absent", None
    try:
        parsed = parse_projection(value, cloud_provider)
    except ProjectionInvalid:
        return "fallback_invalid", None
    if parsed.state == "unavailable":
        return "fallback_tombstone", None
    return "hit", parsed


def _log_projection(cloud_provider: str, outcome: str, *, age_s: int, rows: int, started: float) -> None:
    logger.info(
        "picker_projection provider=%s outcome=%s age_s=%d rows=%d duration_ms=%d",
        cloud_provider,
        outcome,
        age_s,
        rows,
        round((time.monotonic() - started) * 1000),
    )


def _collect_account_options(cloud_provider: str, search: str | None, deadline: Deadline | None) -> list:
    if not is_enabled(PROJECTION_FLAG):
        return _iterate_account_options(cloud_provider, search, deadline)

    started = time.monotonic()
    if deadline is not None and not attempt_fits(deadline):
        logger.warning("picker_budget_exhausted provider=%s pages=0 evaluated=0 duration_ms=0", cloud_provider)
        return []

    outcome, parsed = _read_projection(cloud_provider)
    if parsed is None:
        _log_projection(cloud_provider, outcome, age_s=0, rows=0, started=started)
        return _iterate_account_options(cloud_provider, search, deadline)

    # A stale ok row is served on purpose: the writer tombstones any row it knows is incomplete.
    matched = match_entries(
        parsed.entries,
        search,
        refuse_permanent=is_enabled(REFUSE_PERMANENT_ROLES_FLAG),
    )
    options = options_from_entries(matched.entries, cloud_provider)
    age_s = max(0, (_now_us() - parsed.generation) // 1_000_000)
    _log_projection(cloud_provider, "hit", age_s=age_s, rows=parsed.valid_rows, started=started)
    return options


def _iterate_account_options(cloud_provider: str, search: str | None, deadline: Deadline | None) -> list:
    progress = AccountSearchProgress()
    started_remaining = deadline.remaining() if deadline is not None else None
    options = []
    invalid_reasons = Counter()
    try:
        for account in iter_provider_account_matches(
            cloud_provider,
            search,
            deadline=deadline,
            progress=progress,
        ):
            try:
                validate_account_role_catalog(account, cloud_provider)
                options.append(_build_account_option(account, cloud_provider))
            except (RoleCatalogValidationError, _AccountOptionValidationError) as error:
                invalid_reasons[error.code] += 1
            if len(options) >= SUGGESTION_OPTION_CAP:
                break
    except Exception as error:
        # Optional work: a transient query failure acks what was already
        # collected, like budget exhaustion. Anything else still propagates.
        if not is_retryable(error):
            raise
        logger.warning(
            "picker_query_failed provider=%s pages=%d evaluated=%d exception_class=%s",
            cloud_provider,
            progress.pages,
            progress.evaluated,
            type(error).__name__,
        )

    if progress.exhausted:
        duration_ms = round((started_remaining - deadline.remaining()) * 1000)
        logger.warning(
            "picker_budget_exhausted provider=%s pages=%d evaluated=%d duration_ms=%d",
            cloud_provider,
            progress.pages,
            progress.evaluated,
            duration_ms,
        )

    if invalid_reasons:
        reason_counts = ",".join(f"{reason}={count}" for reason, count in sorted(invalid_reasons.items()))
        logger.warning(
            "Filtered invalid account options (invalid_count=%d, reasons=%s)",
            sum(invalid_reasons.values()),
            reason_counts,
        )
    return options


def handle_account_options(ack, body, context=None):
    raw_search_query = body.get("value", "")
    search_query = raw_search_query if isinstance(raw_search_query, str) and raw_search_query else None
    cloud_provider = json.loads(body["view"]["private_metadata"])["cloud_provider"]
    options = _collect_account_options(cloud_provider, search_query, deadline_from_context(context))
    ack(options=options)
