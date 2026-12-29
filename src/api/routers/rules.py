"""Admin API for the ORDERED access ruleset — one GET, one conditional PUT.

Deliberately list-level, not per-rule CRUD: ordering is the whole point, and
only a whole-document conditional write can commit add/edit/delete/reorder/
posture atomically (spec §5). Route-body discipline is inherited from the
policies router this replaces: authorize, call the core writer, serialize.
No decision symbols are imported (tests/api/test_api_layering.py)."""

from typing import Literal, Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field, StrictInt, field_validator

from src.api.auth import Principal, admin_or_role, require_principal
from src.api.deps import AdminPrincipal
from src.api.errors import ApiError
from src.api.scopes import require_scope
from src.core.errors import NotAuthorized
from src.core.provider_catalog import RULE_ONLY_PROVIDERS
from src.core.policies import SCIM_ID_PATTERN, get_ruleset
from src.core.scim_store import list_group_records
from src.services.revocation import SUPPORTED_CLOUD_PROVIDERS

router = APIRouter(tags=["rules"])

_RULES_ADMIN_ACTOR_TYPES = ("oauth_user", "api_key")


def _require_rules_admin_actor(principal: Principal = Depends(require_principal)) -> None:
    # Verbatim port of _require_policy_admin_actor (policies router): authoring
    # the rules approvals are judged against is a larger capability than
    # approvals:write alone, so DCR/MCP oauth clients stay excluded.
    if principal.actor_type not in _RULES_ADMIN_ACTOR_TYPES:
        raise NotAuthorized("This credential type cannot manage access rules")
    if principal.actor_type == "oauth_user" and not principal.first_party:
        raise NotAuthorized("This credential type cannot manage access rules")


class PrincipalWrite(BaseModel):
    everyone: bool = False
    groups: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)

    @field_validator("groups")
    @classmethod
    def _scim_ids_only(cls, value: list[str]) -> list[str]:
        cleaned = []
        for entry in value:
            candidate = entry.strip() if isinstance(entry, str) else ""
            if not SCIM_ID_PATTERN.match(candidate):
                raise ValueError("principal.groups must contain SCIM group ids, never display names")
            cleaned.append(candidate)
        return cleaned


class RuleWrite(BaseModel):
    rule_id: Optional[str] = None  # None => server assigns
    description: Optional[str] = None
    providers: list[str]
    accounts: list[str]
    permissions: list[str]
    principal: PrincipalWrite
    action: Literal["allow", "require_approval", "deny"]
    enabled: bool = True
    # None (the default) preserves the tri-state semantics core's evaluate_ruleset
    # relies on: ABSENT means "matches both human- and agent-initiated requests",
    # which is a different match than an explicit False. Must round-trip as
    # absent, never coerced to False by an eager default. See _require_rules_admin_actor's
    # docstring reference and Task 10 Part B (Task 5 review finding): the previous
    # version of this model omitted the field entirely, so every console PUT
    # silently stripped it from whatever the document already had.
    agent_initiated: Optional[bool] = None
    azure_max_hours: Optional[StrictInt] = None

    @field_validator("providers")
    @classmethod
    def _known_providers(cls, value: list[str]) -> list[str]:
        for entry in value:
            if entry != "*" and entry not in SUPPORTED_CLOUD_PROVIDERS and entry not in RULE_ONLY_PROVIDERS:
                allowed = sorted(SUPPORTED_CLOUD_PROVIDERS | RULE_ONLY_PROVIDERS)
                raise ValueError(f"providers must be '*' or one of {allowed}")
        return value

    @field_validator("accounts")
    @classmethod
    def _non_empty_accounts(cls, value: list[str]) -> list[str]:
        if not value:
            raise ValueError("accounts must be a non-empty list")
        return value

    @field_validator("permissions")
    @classmethod
    def _non_empty_permissions(cls, value: list[str]) -> list[str]:
        if not value:
            raise ValueError("permissions must be a non-empty list")
        return value


class RulesetWrite(BaseModel):
    version: int = Field(ge=0)
    default_action: Literal["allow", "deny"]
    rules: list[RuleWrite]


class PrincipalGroupRead(BaseModel):
    scim_id: str
    display_name: Optional[str] = None
    exists: bool


class PrincipalRead(BaseModel):
    everyone: bool = False
    groups: list[PrincipalGroupRead] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)


class RuleRead(BaseModel):
    rule_id: str
    description: Optional[str] = None
    providers: list[str]
    accounts: list[str]
    permissions: list[str]
    principal: PrincipalRead
    action: str
    enabled: bool
    created_at: Optional[str] = None
    updated_at: Optional[str] = None
    updated_by: Optional[str] = None
    # Same tri-state contract as RuleWrite.agent_initiated: None means absent
    # in the stored document (matches both human and agent), not False.
    agent_initiated: Optional[bool] = None
    azure_max_hours: Optional[int] = None


class RulesetRead(BaseModel):
    version: int
    default_action: str
    rules: list[RuleRead]
    updated_at: Optional[str] = None
    updated_by: Optional[str] = None


def _read_model(document: dict, live: dict[str, Optional[str]]) -> RulesetRead:
    rules = []
    for rule in document.get("rules") or []:
        principal = rule.get("principal") or {}
        rules.append(
            RuleRead(
                rule_id=rule.get("rule_id", ""),
                description=rule.get("description"),
                providers=list(rule.get("providers") or []),
                accounts=list(rule.get("accounts") or []),
                permissions=list(rule.get("permissions") or []),
                principal=PrincipalRead(
                    everyone=principal.get("everyone") is True,
                    groups=[
                        PrincipalGroupRead(scim_id=g, display_name=live.get(g), exists=g in live)
                        for g in (principal.get("groups") or [])
                    ],
                    users=list(principal.get("users") or []),
                ),
                action=rule.get("action", ""),
                enabled=rule.get("enabled") is True,
                created_at=rule.get("created_at"),
                updated_at=rule.get("updated_at"),
                updated_by=rule.get("updated_by"),
                # Bare .get, NOT `is True` -- absent must surface as None,
                # never collapsed to False (see RuleRead.agent_initiated).
                agent_initiated=rule.get("agent_initiated"),
                azure_max_hours=rule.get("azure_max_hours"),
            )
        )
    return RulesetRead(
        version=int(document.get("version") or 0),
        default_action=document.get("default_action") or "deny",
        rules=rules,
        updated_at=document.get("updated_at"),
        updated_by=document.get("updated_by"),
    )


def _live_group_names() -> dict[str, Optional[str]]:
    return {
        record["scim_id"]: record.get("display_name")
        for record in list_group_records()
        if isinstance(record, dict) and record.get("scim_id")
    }


@router.get("/v1/rules", response_model=RulesetRead, summary="Read the ordered access ruleset")
def read_ruleset(principal: Principal = Depends(admin_or_role("GET /v1/rules"))) -> RulesetRead:
    document = get_ruleset()
    if document is None:
        return RulesetRead(version=0, default_action="deny", rules=[])
    return _read_model(document, _live_group_names())


@router.put(
    "/v1/rules",
    response_model=RulesetRead,
    summary="Replace the ordered access ruleset",
    dependencies=[Depends(require_scope("approvals:write")), Depends(_require_rules_admin_actor)],
)
def replace_ruleset(body: RulesetWrite, principal: AdminPrincipal) -> RulesetRead:
    # BLOCKER 1 (WRITE SIDE): THIS HANDLER NO LONGER AUTHORS THE RULESET.
    #
    # The ordered ruleset is the document the GitHub authority evaluates, and
    # it lives in PROTECTED storage that only the trusted boundary may write.
    # The boundary intercepts ``PUT /v1/rules`` above this Lambda
    # (``src/security/admin_authoring.py``), so in normal operation this body
    # is unreachable -- the console never gets here.
    #
    # IT REFUSES EXPLICITLY RATHER THAN BEING LEFT AS DEAD CODE, and that is
    # the point of keeping it. The general API's default endpoint is still
    # directly invocable, and after the IAM revocation the write underneath
    # would fail as an opaque AccessDenied 500 -- sending an operator to look
    # for a database fault instead of a routing one. A named 409 says what is
    # actually true: this surface is no longer the writer.
    # The console body's normalisation contract now lives in
    # src/core/ruleset_authoring.py, shared with the boundary's writer, and is
    # pinned by tests/core/test_ruleset_authoring.py.
    raise ApiError(
        "authoring_moved",
        "The ordered ruleset is authored through the trusted boundary "
        "(PUT /v1/rules via the console session), not through this endpoint.",
        409,
    )
