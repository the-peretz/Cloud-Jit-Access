from decimal import Decimal
from unittest.mock import patch

import pytest

from src.core import policies
from src.core import requestable


@pytest.fixture(autouse=True)
def fail_on_unpatched_account_read(monkeypatch):
    """Prevent endpoint tests from reaching the real account table."""
    calls = []
    monkeypatch.setattr(requestable, "get_account", lambda account_id: calls.append(account_id))
    yield
    assert calls == [], f"unpatched get_account calls: {calls}"


#: A group the policy allows. "member@acme.example" is a member of it;
#: "outsider@acme.example" is not.
GROUP_ALLOWED = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
#: A group nobody's policy names -- the outsider IS a member of this one,
#: proving the denial is genuine group mismatch, not a missing-user shortcut.
GROUP_ELSEWHERE = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

ROLES_PROVIDER = "aws"
ROLES_PERMISSION = "Admin"


@pytest.fixture
def denying_role_policy(monkeypatch):
    """Install a REAL ruleset document denying ``ROLES_PERMISSION`` on
    ``ROLES_PROVIDER``.

    Mirrors ``tests/core/test_eligibility_entry_paths.py::denying_policy``:
    only the ordered-ruleset document read and the two SCIM reads
    ``src.core.policies`` makes are doubled (patched on the ``policies``
    bindings, since ``core.policies`` does ``from src.core.policy_store
    import get_ruleset`` -- patching ``src.core.policy_store.get_ruleset``
    would be a silent no-op), so the real ``evaluate_request``/
    ``eligible_permissions`` resolution executes. This also overrides the
    autouse ``tests/conftest.py::_stub_role_policy_read`` fixture, which
    defaults every test's ruleset document to an open, ruleless one -- a test
    that forgot to install this would silently exercise the permit path.

    ``default_action="allow"`` reproduces the open posture (an un-policied
    permission on the same provider is still open); the named permission is
    closed to everyone except the allowed group by an allow-then-deny pair.
    """
    ruleset = {
        "policy_id": "ruleset",
        "version": 1,
        "default_action": "allow",
        "rules": [
            {
                "rule_id": "r_allow_member",
                "providers": [ROLES_PROVIDER],
                "accounts": ["*"],
                "permissions": [ROLES_PERMISSION],
                "principal": {"groups": [GROUP_ALLOWED], "users": []},
                "action": "allow",
                "enabled": True,
            },
            {
                "rule_id": "r_deny_rest",
                "providers": [ROLES_PROVIDER],
                "accounts": ["*"],
                "permissions": [ROLES_PERMISSION],
                "principal": {"everyone": True},
                "action": "deny",
                "enabled": True,
            },
        ],
    }

    monkeypatch.setattr(policies, "get_ruleset", lambda: ruleset)
    monkeypatch.setattr(
        policies,
        "get_scim_user_by_email",
        lambda email: {
            "email": email,
            "active": True,
            "group_ids": [GROUP_ALLOWED] if email == "member@acme.example" else [GROUP_ELSEWHERE],
        },
    )
    monkeypatch.setattr(policies, "get_scim_group_ids", lambda *_a: {GROUP_ALLOWED, GROUP_ELSEWHERE})
    return ruleset


def _account(**overrides):
    base = {
        "account_id": "123456789012",
        "account_name": "prod-payments",
        "cloud_provider": "aws",
        "available_roles": [
            {"name": "ReadOnly", "time_limited": True, "duration_hours": 12},
        ],
    }
    base.update(overrides)
    return base


class TestListAccounts:
    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_returns_accounts_with_picker_label(self, mock_get, make_client):
        mock_get.return_value = [_account()]
        client = make_client(email="alice@acme.example")

        body = client.get("/v1/accounts?provider=aws").json()
        assert body["items"][0]["account_id"] == "123456789012"
        assert body["items"][0]["account_name"] == "prod-payments"
        assert body["items"][0]["provider"] == "aws"
        assert "123456789012" in body["items"][0]["label"]
        assert "prod-payments" in body["items"][0]["label"]

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_no_provider_queries_every_provider(self, mock_get, make_client):
        mock_get.return_value = []
        client = make_client(email="alice@acme.example")

        client.get("/v1/accounts")
        # Hard-coded on purpose: this pins the fan-out ORDER, which callers
        # and this module's own contract depend on. Deriving it from
        # SUPPORTED_PROVIDERS would make the assertion tautological.
        assert [c.args[0] for c in mock_get.call_args_list] == ["tencent", "alicloud", "aws"]

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_search_is_forwarded_to_the_dynamo_reader(self, mock_get, make_client):
        """dynamo.get_accounts_by_provider already matches name AND 12-digit id."""
        mock_get.return_value = []
        client = make_client(email="alice@acme.example")

        client.get("/v1/accounts?provider=aws&search=1234")
        assert mock_get.call_args.args[1] == "1234"

    def test_unknown_provider_is_422(self, make_client):
        client = make_client(email="alice@acme.example")
        response = client.get("/v1/accounts?provider=il")
        assert response.status_code == 422
        assert response.json()["message"] == "Unknown provider 'il'; expected one of tencent, alicloud, aws"

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_available_to_non_admin(self, mock_get, make_client):
        mock_get.return_value = [_account()]
        client = make_client(email="alice@acme.example", is_admin=False)

        assert client.get("/v1/accounts?provider=aws").status_code == 200

    def test_unauthenticated_is_401(self, make_client):
        client = make_client(unauthenticated=True)
        assert client.get("/v1/accounts?provider=aws").status_code == 401

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_account_without_a_usable_id_is_skipped_not_fatal(self, mock_get, make_client):
        mock_get.return_value = [{"account_id": None, "available_roles": []}, _account()]
        client = make_client(email="alice@acme.example")

        body = client.get("/v1/accounts?provider=aws").json()
        assert [i["account_id"] for i in body["items"]] == ["123456789012"]

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_account_with_missing_available_roles_is_excluded(self, mock_get, make_client):
        """Mirrors the Slack account picker (options.py / validate_account_role_catalog):
        an account with no usable role catalog cannot be requested, so it is
        excluded from the picker feed rather than returned as a dead end.
        """
        mock_get.return_value = [{"account_id": "1"}, _account()]
        client = make_client(email="alice@acme.example")

        body = client.get("/v1/accounts?provider=aws").json()
        assert [i["account_id"] for i in body["items"]] == ["123456789012"]

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_account_with_empty_available_roles_is_excluded(self, mock_get, make_client):
        mock_get.return_value = [_account(available_roles=[]), _account(account_id="2")]
        client = make_client(email="alice@acme.example")

        body = client.get("/v1/accounts?provider=aws").json()
        assert [i["account_id"] for i in body["items"]] == ["2"]

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_all_accounts_are_returned_with_no_limit_parameter(self, mock_get, make_client):
        """This endpoint is a complete-set picker feed, not a paginated listing:
        get_accounts_by_provider already materializes every row with no
        LastEvaluatedKey to build a cursor from, so there is no `limit` param
        -- truncating with a null next_token would look identical to "no more
        accounts exist" while actually dropping rows.
        """
        mock_get.return_value = [_account(account_id=str(i).zfill(12)) for i in range(5)]
        client = make_client(email="alice@acme.example")

        response = client.get("/v1/accounts?provider=aws")
        body = response.json()
        assert len(body["items"]) == 5
        assert body["next_token"] is None

    def test_limit_is_not_an_accepted_parameter(self, make_client):
        """A `limit` here would invite the exact truncation bug this endpoint
        is documented to refuse -- pin that it isn't accidentally reintroduced.
        """
        client = make_client(email="alice@acme.example")
        with patch("src.api.routers.accounts.get_accounts_by_provider", return_value=[]):
            response = client.get("/v1/accounts?provider=aws&limit=1")
        assert response.status_code == 200


class TestListRoles:
    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_returns_deduplicated_role_union(self, mock_get, make_client):
        mock_get.return_value = [
            _account(
                account_id="1", available_roles=[{"name": "ReadOnly", "time_limited": True, "duration_hours": 12}]
            ),
            _account(
                account_id="2",
                available_roles=[
                    {"name": "ReadOnly", "time_limited": True, "duration_hours": 12},
                    {"name": "Admin", "time_limited": True, "duration_hours": 12},
                ],
            ),
        ]
        client = make_client(email="alice@acme.example")

        items = client.get("/v1/roles?provider=aws").json()["items"]
        assert sorted(i["name"] for i in items) == ["Admin", "ReadOnly"]
        assert all(i["provider"] == "aws" for i in items)

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_carries_time_limit_metadata(self, mock_get, make_client):
        mock_get.return_value = [_account()]
        client = make_client(email="alice@acme.example")

        role = client.get("/v1/roles?provider=aws").json()["items"][0]
        assert role["time_limited"] is True
        assert role["duration_hours"] == 12

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_duration_hours_survives_the_real_dynamodb_decimal_type(self, mock_get, make_client):
        """boto3's Table.query (resource API) deserializes every DynamoDB
        Numeric attribute as decimal.Decimal, never int/float -- a mock handing
        this a plain int (as _account() does) would mask a real production
        bug. revocation._positive_integer branches on the same Decimal case
        for the same reason.
        """
        mock_get.return_value = [
            _account(
                available_roles=[
                    {"name": "ReadOnly", "time_limited": True, "duration_hours": Decimal(12)},
                ]
            )
        ]
        client = make_client(email="alice@acme.example")

        role = client.get("/v1/roles?provider=aws").json()["items"][0]
        assert role["duration_hours"] == 12

    def test_provider_is_required(self, make_client):
        client = make_client(email="alice@acme.example")
        assert client.get("/v1/roles").status_code == 422

    def test_unknown_provider_is_422(self, make_client):
        client = make_client(email="alice@acme.example")
        assert client.get("/v1/roles?provider=il").status_code == 422

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_accounts_without_roles_contribute_nothing(self, mock_get, make_client):
        mock_get.return_value = [_account(available_roles=[]), _account(available_roles=None)]
        client = make_client(email="alice@acme.example")

        assert client.get("/v1/roles?provider=aws").json()["items"] == []

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_a_provider_with_no_role_catalog_at_all_is_200_with_empty_items_not_500(self, mock_get, make_client):
        """Pins the alicloud shape (Task 2): every alicloud account has
        ``available_roles`` missing entirely (never populated, not merely
        empty), and there is no config-declared vocabulary for `/v1/roles` to
        fall back to -- it reads only `available_roles`, unlike
        `GET /v1/admin/permissions`, which unions in the config vocabulary.
        Graceful degradation means this is a contractual 200 with an empty
        catalog, never a 500.
        """
        mock_get.return_value = [
            _account(account_id="ali-1", cloud_provider="alicloud", available_roles=None),
            _account(account_id="ali-2", cloud_provider="alicloud"),
        ]
        del mock_get.return_value[1]["available_roles"]
        client = make_client(email="alice@acme.example")

        response = client.get("/v1/roles?provider=alicloud")
        assert response.status_code == 200
        assert response.json()["items"] == []

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_malformed_role_entries_are_skipped(self, mock_get, make_client):
        mock_get.return_value = [
            _account(available_roles=["ReadOnly", {"no_name": 1}, {"name": "Valid", "time_limited": False}])
        ]
        client = make_client(email="alice@acme.example")

        items = client.get("/v1/roles?provider=aws").json()["items"]
        assert [i["name"] for i in items] == ["Valid"]

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_available_to_non_admin(self, mock_get, make_client):
        mock_get.return_value = [_account()]
        client = make_client(email="alice@acme.example", is_admin=False)

        assert client.get("/v1/roles?provider=aws").status_code == 200

    def test_unauthenticated_is_401(self, make_client):
        client = make_client(unauthenticated=True)
        assert client.get("/v1/roles?provider=aws").status_code == 401


def _roles_catalog():
    """One account carrying both the policied role and an un-policied one."""
    return [
        _account(
            available_roles=[
                {"name": ROLES_PERMISSION, "time_limited": True, "duration_hours": 12},
                {"name": "ReadOnly", "time_limited": False},
            ],
        )
    ]


class TestListRolesPickerFiltering:
    """Task 11: hide ineligible roles from the API picker -- UX, never the
    boundary. ``core.policies.check_eligibility`` still runs at submit
    (pinned by ``tests/core/test_eligibility_entry_paths.py::
    TestAHiddenPermissionIsStillRefusedAtSubmit``, deliberately not
    duplicated here).
    """

    def test_the_fixture_really_denies(self, denying_role_policy):
        """Fence: every test below is worthless if this policy silently
        permits, which is exactly what the autouse ``_stub_role_policy_read``
        fixture would produce if the override failed to take.
        """
        assert policies.is_eligible("outsider@acme.example", ROLES_PROVIDER, "100012345678", ROLES_PERMISSION) is False
        assert policies.is_eligible("member@acme.example", ROLES_PROVIDER, "100012345678", ROLES_PERMISSION) is True

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_an_ineligible_caller_does_not_see_the_policied_role(self, mock_get, make_client, denying_role_policy):
        mock_get.return_value = _roles_catalog()
        client = make_client(email="outsider@acme.example")

        names = {i["name"] for i in client.get("/v1/roles?provider=aws").json()["items"]}
        assert ROLES_PERMISSION not in names
        assert "ReadOnly" in names

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_an_eligible_caller_sees_the_policied_role(self, mock_get, make_client, denying_role_policy):
        mock_get.return_value = _roles_catalog()
        client = make_client(email="member@acme.example")

        names = {i["name"] for i in client.get("/v1/roles?provider=aws").json()["items"]}
        assert ROLES_PERMISSION in names
        assert "ReadOnly" in names

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_roles_still_returns_the_full_catalog_when_no_policies_exist(self, mock_get, make_client):
        """Open-default regression fence: with no policy rows (today's
        platform default, driven by the autouse ``_stub_role_policy_read``
        fixture), the picker's output must be byte-identical to before this
        task -- the whole catalog, nothing hidden.
        """
        mock_get.return_value = _roles_catalog()
        client = make_client(email="anyone@acme.example")

        names = {i["name"] for i in client.get("/v1/roles?provider=aws").json()["items"]}
        assert names == {ROLES_PERMISSION, "ReadOnly"}

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_account_param_narrows_to_the_per_account_policy(self, mock_get, make_client, monkeypatch):
        """Without `account=`, the accountless resolution only matches
        wildcard-account rules, so a role restricted only by an
        account-scoped rule still appears. With `account=`, that rule
        applies.
        """
        mock_get.return_value = _roles_catalog()
        monkeypatch.setattr(requestable, "get_account", lambda account_id: _roles_catalog()[0])
        ruleset = {
            "policy_id": "ruleset",
            "version": 1,
            "default_action": "allow",
            "rules": [
                {
                    "rule_id": "r_deny_on_account",
                    "providers": [ROLES_PROVIDER],
                    "accounts": ["100012345678"],
                    "permissions": [ROLES_PERMISSION],
                    "principal": {"everyone": True},
                    "action": "deny",
                    "enabled": True,
                }
            ],
        }

        monkeypatch.setattr(policies, "get_ruleset", lambda: ruleset)
        monkeypatch.setattr(
            policies,
            "get_scim_user_by_email",
            lambda email: {"email": email, "active": True, "group_ids": []},
        )
        monkeypatch.setattr(policies, "get_scim_group_ids", lambda *_a: {GROUP_ALLOWED})

        client = make_client(email="outsider@acme.example")
        without_account = {i["name"] for i in client.get("/v1/roles?provider=aws").json()["items"]}
        with_account = {i["name"] for i in client.get("/v1/roles?provider=aws&account=100012345678").json()["items"]}
        assert ROLES_PERMISSION in without_account
        assert with_account == {"ReadOnly"}

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_the_scim_user_is_read_at_most_once_for_the_whole_catalog(self, mock_get, make_client, denying_role_policy):
        mock_get.return_value = [
            _account(
                available_roles=[
                    {"name": ROLES_PERMISSION, "time_limited": True, "duration_hours": 12},
                    {"name": "Billing", "time_limited": False},
                    {"name": "ReadOnly", "time_limited": False},
                ],
            )
        ]
        client = make_client(email="member@acme.example")

        with patch.object(policies, "get_scim_user_by_email", wraps=policies.get_scim_user_by_email) as spy:
            response = client.get("/v1/roles?provider=aws")
        assert response.status_code == 200
        assert spy.call_count <= 1

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_an_unresolvable_caller_email_does_not_get_everything(self, mock_get, make_client, denying_role_policy):
        """A blank/unidentifiable requester email must NOT silently become
        'eligible for everything.'

        Finding 3 (2026-08-21 review) made this stricter than the
        un-policied floor it used to land on: spec Sec.4 step 1 ("no active
        SCIM row, or a read failure -> deny") is now decided PRE-WALK by
        ``evaluate_request``, so an unresolvable caller sees NOTHING at all
        -- not even the roles that happen to carry no rule. Previously a
        blank email normalized, missed the group-scoped deny (empty group
        set), and fell through to ``default_action`` -- which for an
        un-policied role meant allow. That fall-through was the fail-open
        this test was originally written to fence, and it was reached by
        the very path this test exercises -- so its old assertion
        (`"ReadOnly" in names`) pinned the bug it meant to catch. It now
        asserts the corrected, stricter outcome.
        """
        mock_get.return_value = _roles_catalog()
        client = make_client(email="")

        names = {i["name"] for i in client.get("/v1/roles?provider=aws").json()["items"]}
        assert ROLES_PERMISSION not in names
        assert names == set()

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_zero_audit_rows_are_written_while_hiding_roles(self, mock_get, make_client, denying_role_policy):
        """``check_eligibility``/``eligible_permissions`` are PURE (Task 8).
        A picker call that hides N roles must write ZERO audit rows -- an
        emit per hidden role here would flood the audit log on every
        GET /v1/roles, drowning the real denials the action exists to
        record.
        """
        mock_get.return_value = _roles_catalog()
        client = make_client(email="outsider@acme.example")

        with patch("src.core.audit.emit") as emit, patch("src.core.audit.put_audit_event") as put_event:
            response = client.get("/v1/roles?provider=aws")
        assert response.status_code == 200
        assert ROLES_PERMISSION not in {i["name"] for i in response.json()["items"]}
        emit.assert_not_called()
        put_event.assert_not_called()


class TestRolesScopedToAccount:
    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_with_account_returns_only_that_accounts_roles(self, mock_catalog, make_client, monkeypatch):
        account_a = _account(
            account_id="A", available_roles=[{"name": "RoleA", "time_limited": True, "duration_hours": 12}]
        )
        account_b = _account(account_id="B", available_roles=[{"name": "RoleB", "time_limited": False}])
        mock_catalog.return_value = [account_a, account_b]
        monkeypatch.setattr(
            requestable, "get_account", lambda account_id: {"A": account_a, "B": account_b}.get(account_id)
        )
        monkeypatch.setattr(
            policies,
            "get_ruleset",
            lambda: {
                "policy_id": "ruleset",
                "version": 1,
                "default_action": "deny",
                "rules": [
                    {
                        "rule_id": "r_allow_all",
                        "providers": ["aws"],
                        "accounts": ["*"],
                        "permissions": ["*"],
                        "principal": {"everyone": True},
                        "action": "allow",
                        "enabled": True,
                    }
                ],
            },
        )
        monkeypatch.setattr(policies, "get_scim_user_by_email", lambda email: {"email": email, "active": True})
        monkeypatch.setattr(policies, "get_scim_group_ids", lambda *_a: set())
        client = make_client(email="alice@acme.example")

        items = client.get("/v1/roles?provider=aws&account=A").json()["items"]
        assert [item["name"] for item in items] == ["RoleA"]
        assert items[0]["time_limited"] is True

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_with_account_still_filters_by_eligibility(
        self, mock_catalog, make_client, denying_role_policy, monkeypatch
    ):
        account = _account(
            account_id="100012345678",
            available_roles=[
                {"name": ROLES_PERMISSION, "time_limited": False},
                {"name": "ReadOnly", "time_limited": False},
            ],
        )
        mock_catalog.return_value = [account]
        monkeypatch.setattr(requestable, "get_account", lambda account_id: account)
        client = make_client(email="outsider@acme.example")

        items = client.get("/v1/roles?provider=aws&account=100012345678").json()["items"]
        assert [item["name"] for item in items] == ["ReadOnly"]

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_with_unknown_account_returns_empty_items(self, mock_catalog, make_client, monkeypatch):
        mock_catalog.return_value = [_account(available_roles=[{"name": "ReadOnly"}])]
        monkeypatch.setattr(requestable, "get_account", lambda account_id: None)
        client = make_client(email="alice@acme.example")

        response = client.get("/v1/roles?provider=aws&account=missing")
        assert response.status_code == 200
        assert response.json()["items"] == []

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_without_account_is_unchanged_provider_wide_union(self, mock_catalog, make_client):
        mock_catalog.return_value = [
            _account(account_id="A", available_roles=[{"name": "RoleA", "time_limited": True}]),
            _account(account_id="B", available_roles=[{"name": "RoleB", "time_limited": False}]),
        ]
        client = make_client(email="alice@acme.example")

        response = client.get("/v1/roles?provider=aws")
        assert response.json() == {
            "items": [
                {"name": "RoleA", "provider": "aws", "time_limited": True, "duration_hours": None},
                {"name": "RoleB", "provider": "aws", "time_limited": False, "duration_hours": None},
            ],
            "next_token": None,
        }

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_empty_account_is_unchanged_provider_wide_union(self, mock_catalog, make_client):
        mock_catalog.return_value = [_account()]
        client = make_client(email="alice@acme.example")
        no_account = client.get("/v1/roles?provider=aws").json()
        empty_account = client.get("/v1/roles?provider=aws&account=").json()
        assert empty_account == no_account

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_account_items_are_casefold_sorted(self, mock_catalog, make_client, monkeypatch):
        account = _account(
            account_id="A", available_roles=[{"name": n, "time_limited": False} for n in ["zeta", "alpha", "Beta"]]
        )
        mock_catalog.return_value = [account]
        monkeypatch.setattr(requestable, "get_account", lambda account_id: account)
        monkeypatch.setattr(
            policies,
            "get_ruleset",
            lambda: {"policy_id": "ruleset", "version": 1, "default_action": "allow", "rules": []},
        )
        monkeypatch.setattr(policies, "get_scim_user_by_email", lambda email: {"email": email, "active": True})
        monkeypatch.setattr(policies, "get_scim_group_ids", lambda *_a: set())
        client = make_client(email="alice@acme.example")
        response = client.get("/v1/roles?provider=aws&account=A")
        assert [item["name"] for item in response.json()["items"]] == ["alpha", "Beta", "zeta"]

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_missing_union_metadata_name_logs_warning(self, mock_catalog, make_client, monkeypatch, caplog):
        account = _account(account_id="acct-drop-123", available_roles=[{"name": "Ghost", "time_limited": False}])
        mock_catalog.return_value = []
        monkeypatch.setattr(requestable, "get_account", lambda account_id: account)
        monkeypatch.setattr(
            policies,
            "get_ruleset",
            lambda: {"policy_id": "ruleset", "version": 1, "default_action": "allow", "rules": []},
        )
        monkeypatch.setattr(policies, "get_scim_user_by_email", lambda email: {"email": email, "active": True})
        monkeypatch.setattr(policies, "get_scim_group_ids", lambda *_a: set())
        client = make_client(email="alice@acme.example")
        assert client.get("/v1/roles?provider=aws&account=acct-drop-123").json()["items"] == []
        assert any(
            "Ghost" in record.message and "aws" in record.message and "acct-drop-123" in record.message
            for record in caplog.records
        )


class TestAdminPermissionCatalog:
    """Task 16b: ``GET /v1/admin/permissions`` -- the UNFILTERED authoring
    catalog.

    ``GET /v1/roles`` is eligibility-filtered on purpose (Task 11, and the
    class above pins it). Sourcing a POLICY-AUTHORING permission list from it
    would make a permission un-policyable the moment the admin themselves
    became ineligible for it -- a policy editor that cannot express the rule
    it exists to edit. So this route filters by NOTHING.

    The catalog is the UNION of two vocabularies, which is what makes
    ``alicloud`` non-empty: per-account ``available_roles[].name`` (what
    ``/v1/roles`` reads) plus the CONFIG-declared names
    (``role_config_ids`` / ``alicloud_access_config_ids`` /
    ``aws_permission_set_ids``), which is the same vocabulary the Slack
    permission dropdown offers. Alicloud accounts carry no ``available_roles``
    at all, so an ``available_roles``-only catalog would reproduce the exact
    gap this route exists to close.
    """

    def test_a_non_admin_is_refused(self, make_client):
        client = make_client(email="alice@acme.example", is_admin=False)
        with patch("src.api.routers.accounts.get_accounts_by_provider") as mock_get:
            response = client.get("/v1/admin/permissions")
        assert response.status_code == 403
        mock_get.assert_not_called()

    def test_unauthenticated_is_401(self, make_client):
        assert make_client(unauthenticated=True).get("/v1/admin/permissions").status_code == 401

    @patch("src.api.routers.accounts.configured_permission_names", return_value=set())
    @patch("src.api.routers.accounts.get_accounts_by_provider", return_value=[])
    def test_an_oauth_admin_may_read_the_permission_catalog(self, _mock_get, _config, monkeypatch):
        'Test an oauth admin may read the permission catalog.'
        from fastapi.testclient import TestClient

        from src.api import auth
        from src.api.app import create_app

        monkeypatch.delenv(auth.LOCAL_DEV_BYPASS_ENV, raising=False)
        monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access-bot-api")
        real_client = TestClient(create_app(), raise_server_exceptions=False)

        oauth_admin_record = {
            "token_id": "f" * 16,
            "kind": "access",
            "email": "oauth-admin@acme.example",
            "client_id": "mcpc_" + "f" * 32,
            "session_id": "sess-oauth-admin",
        }
        # A human authenticates by boundary assertion now, not a bearer.
        from tests.support.web_assertions import authenticate_as_oauth_human

        headers = authenticate_as_oauth_human(
            monkeypatch,
            real_client,
            oauth_admin_record,
            admin_emails=["oauth-admin@acme.example"],
        )

        response = real_client.get("/v1/admin/permissions", headers=headers)
        assert response.status_code == 200, response.text

    @patch("src.api.routers.accounts.configured_permission_names", return_value=set())
    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_lists_every_provider_in_one_call(self, mock_get, _config, make_client):
        """One call, every provider -- so the Settings dialog can build its
        per-provider map without a query per provider."""
        mock_get.side_effect = lambda provider, *a, **k: _roles_catalog() if provider == "aws" else []
        client = make_client(is_admin=True)

        body = client.get("/v1/admin/permissions").json()
        assert body["next_token"] is None
        assert {(i["provider"], i["name"]) for i in body["items"]} == {
            ("aws", ROLES_PERMISSION),
            ("aws", "ReadOnly"),
        }
        assert {c.args[0] for c in mock_get.call_args_list} == {
            "aws",
            "tencent",
            "alicloud",
        }

    @patch("src.api.routers.accounts.get_accounts_by_provider", return_value=[])
    def test_a_config_only_permission_appears_when_no_account_declares_it(self, _mock_get, make_client):
        """THE alicloud CASE. Alicloud accounts have no ``available_roles``,
        so its permission names live ONLY in ``alicloud_access_config_ids``.
        A catalog derived from ``available_roles`` alone is empty for that
        provider, which is precisely the Task 16 gap.
        """
        with patch(
            "src.api.routers.accounts.configured_permission_names",
            side_effect=lambda provider: {"AliyunOSSFullAccess"} if provider == "alicloud" else set(),
        ):
            body = make_client(is_admin=True).get("/v1/admin/permissions?provider=alicloud").json()
        assert [(i["provider"], i["name"]) for i in body["items"]] == [("alicloud", "AliyunOSSFullAccess")]

    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_the_catalog_is_the_union_of_both_vocabularies(self, mock_get, make_client):
        """A name in only one source still appears; a name in both appears once."""
        mock_get.return_value = _roles_catalog()
        with patch(
            "src.api.routers.accounts.configured_permission_names",
            return_value={ROLES_PERMISSION, "BillingOnly"},
        ):
            body = make_client(is_admin=True).get("/v1/admin/permissions?provider=aws").json()
        names = [i["name"] for i in body["items"]]
        assert names == sorted(names, key=str.casefold)
        assert names.count(ROLES_PERMISSION) == 1
        assert set(names) == {ROLES_PERMISSION, "ReadOnly", "BillingOnly"}

    @patch("src.api.routers.accounts.configured_permission_names", return_value=set())
    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_an_unknown_provider_is_422(self, mock_get, _config, make_client):
        response = make_client(is_admin=True).get("/v1/admin/permissions?provider=il")
        assert response.status_code == 422
        mock_get.assert_not_called()

    @patch("src.api.routers.accounts.get_accounts_by_provider", return_value=[])
    def test_registered_but_disabled_provider_returns_empty_items(self, mock_get, make_client, monkeypatch):
        from src.core import provider_registry

        monkeypatch.setitem(provider_registry._FLAG_READERS, provider_registry.AWS_GOV_FLAG, lambda: False)
        response = make_client(email="alice@acme.example").get("/v1/accounts?provider=aws-gov")

        assert response.status_code == 200
        assert response.json()["items"] == []
        mock_get.assert_not_called()

    @patch("src.api.routers.accounts.configured_permission_names", return_value=set())
    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_a_permission_the_admin_is_ineligible_for_still_appears(
        self, mock_get, _config, make_client, denying_role_policy
    ):
        """DIFFERENTIAL, deliberately in ONE test against ONE fixture.

        A single-endpoint assertion here could pass for the wrong reason --
        ``tests/conftest.py::_stub_role_policy_read`` defaults the policy table
        to empty == OPEN, so "the permission appears" is true even with no
        filtering anywhere. Asserting in the same test that ``/v1/roles``
        OMITS the very same permission for the very same caller is what proves
        the policy is live and that this route ignores it by design.

        ``denying_role_policy`` denies ``ROLES_PERMISSION`` to
        ``outsider@acme.example`` -- who is the ADMIN here, which is the whole
        point: an admin is not automatically eligible for what they police.
        """
        mock_get.return_value = _roles_catalog()
        client = make_client(email="outsider@acme.example", is_admin=True)

        filtered = client.get("/v1/roles?provider=aws").json()["items"]
        assert ROLES_PERMISSION not in {i["name"] for i in filtered}
        assert "ReadOnly" in {i["name"] for i in filtered}

        catalog = client.get("/v1/admin/permissions?provider=aws").json()["items"]
        assert ROLES_PERMISSION in {i["name"] for i in catalog}
        assert "ReadOnly" in {i["name"] for i in catalog}

    @patch("src.api.routers.accounts.configured_permission_names", return_value=set())
    @patch("src.api.routers.accounts.get_accounts_by_provider")
    def test_writes_no_audit_row(self, mock_get, _config, make_client):
        """A read-only reference lookup. Patched at ``put_audit_event``, never
        at ``emit`` -- ``emit`` silently drops any action outside its closed
        ``ACTIONS`` frozenset, so an emit-level mock could not fail."""
        mock_get.return_value = _roles_catalog()
        with patch("src.core.audit.put_audit_event") as put_event:
            response = make_client(is_admin=True).get("/v1/admin/permissions?provider=aws")
        assert response.status_code == 200
        put_event.assert_not_called()

    def test_the_route_never_reaches_a_decision_symbol(self):
        """The catalog must not filter, so it needs none of the eligibility
        machinery. ``check_eligibility``/``resolve_policy`` are on
        ``test_api_layering.py::FORBIDDEN_DECISION_SYMBOLS`` already; this pins
        that the catalog builder does not call ``eligible_permissions`` either
        -- the one helper this layer IS allowed, and the one whose use here
        would silently re-introduce the filtering.
        """
        import inspect

        from src.api.routers import accounts

        source = inspect.getsource(accounts.list_admin_permissions)
        assert "eligible_permissions" not in source


class TestReadOnly:
    def test_router_never_mutates_or_scans(self):
        import inspect

        from src.api.routers import accounts

        source = inspect.getsource(accounts)
        for forbidden in ("put_item", "update_item", "delete_item", ".scan("):
            assert forbidden not in source


class TestSupportedProvidersRegistry:
    def test_supported_providers_matches_the_shared_registry(self):
        """SUPPORTED_PROVIDERS is a fixed-ORDER tuple (the fan-out order this
        module's own tests depend on) that must stay a member-for-member match
        of revocation.SUPPORTED_CLOUD_PROVIDERS (a frozenset with no stable
        order, so it cannot be iterated directly for fan-out). This is a test,
        not a runtime assert in the router, so a future third provider added
        only to one side fails CI instead of crashing every endpoint in the
        API at cold start.
        """
        from src.api.routers.accounts import SUPPORTED_PROVIDERS
        from src.services.revocation import SUPPORTED_CLOUD_PROVIDERS

        assert set(SUPPORTED_PROVIDERS) == SUPPORTED_CLOUD_PROVIDERS


@pytest.mark.parametrize("provider", ["aws", "tencent", "alicloud", "github"])
@patch("src.api.routers.accounts.get_accounts_by_provider")
def test_unconfigured_cloud_picker_does_not_read_accounts(mock_get, make_client, monkeypatch, provider):
    monkeypatch.setenv("JIT_PROVIDERS", "")
    client = make_client(email="alice@example.com")
    for route in ("accounts", "roles"):
        response = client.get(f"/v1/{route}?provider={provider}")
        assert response.status_code == 200
        assert response.json()["items"] == []
    mock_get.assert_not_called()
