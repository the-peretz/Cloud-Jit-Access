from contextlib import ExitStack
from unittest.mock import MagicMock, patch

import pytest

from src.core.errors import InvalidState, NotFound
from src.services.providers.errors import ProviderCredentialsMissing, ProviderOperationFailed


@pytest.fixture(autouse=True)
def _no_marker_index_read():
    """The queue-disabled pass counts retire markers (R5-24) from the access-requests index; these Plan 1 tests
    patch only the sweep's own seams, so default that read to EMPTY. tests/core/sandbox/test_convergence.py
    exercises the real count against moto."""
    with patch("src.core.sandbox.ownership.rows_with_retire_marker", return_value=[]):
        yield


KEEP_ADMIN = "arn:aws:sso:::permissionSet/ssoins-1/ps-ad0e1"
KEEP_DOORWAY = "arn:aws:sso:::permissionSet/ssoins-1/ps-d00a1"
PS_DEV = "arn:aws:sso:::permissionSet/ssoins-1/ps-de01"
ACCOUNT = "222222222222"
OTHER = "333333333333"
ROOT_OU = "ou-61tr-xxxxxxxx"


def _grant(request_id, account_id):
    grant = MagicMock()
    grant.request_id = request_id
    grant.account_id = account_id
    return grant


def _assignment(principal_id, arn=PS_DEV, principal_type="USER"):
    return {"permission_set_arn": arn, "principal_type": principal_type, "principal_id": principal_id}


ADMIN_GROUP = _assignment("g-admin", KEEP_ADMIN, "GROUP")
DOORWAY_GROUP = _assignment("g-door", KEEP_DOORWAY, "GROUP")
STRAY_USER = _assignment("u-stray")


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class FakeIdc:
    """A tiny IDC: per-account assignment lists that deletions really remove."""

    def __init__(
        self,
        assignments,
        *,
        delete_fails=(),
        wait_result=True,
        list_errors=None,
        clock=None,
        wait_cost=0,
        tagged=None,
        ou_pool=(),
        tag_errors=(),
        ou_error=None,
    ):
        # None means every account carries the pool tag (the live confirmation passes).
        self.tagged = tagged
        self.ou_pool = set(ou_pool)
        self.tag_errors = set(tag_errors)
        self.ou_error = ou_error
        self.tag_calls = []
        self.assignments = {k: list(v) for k, v in assignments.items()}
        self.delete_fails = set(delete_fails)
        self.wait_result = wait_result
        self.list_errors = dict(list_errors or {})
        self.clock = clock
        self.wait_cost = wait_cost
        self.deleted = []
        self.waited = []
        self.list_calls = []

    def account_has_pool_tag(self, account_id):
        self.tag_calls.append(account_id)
        if account_id in self.tag_errors:
            raise ProviderOperationFailed("aws", "account_has_pool_tag", "RuntimeError", None)
        return True if self.tagged is None else account_id in self.tagged

    def list_pool_account_ids(self, root_ou_id):
        if self.ou_error is not None:
            raise self.ou_error
        return frozenset(self.ou_pool)

    def list_account_assignments_all(self, account_id):
        self.list_calls.append(account_id)
        error = self.list_errors.get(account_id)
        if error is not None:
            raise error
        return list(self.assignments[account_id])

    def delete_account_assignment_raw(self, account_id, permission_set_arn, principal_type, principal_id):
        if principal_id in self.delete_fails:
            return {"success": False, "error": "Provider revoke failed: Throttling", "request_id": None}
        self.deleted.append((account_id, permission_set_arn, principal_type, principal_id))
        self.assignments[account_id] = [a for a in self.assignments[account_id] if a["principal_id"] != principal_id]
        return {"success": True, "error": None, "request_id": f"del-{principal_id}"}

    def wait_assignment_deletion(self, request_id, **kwargs):
        self.waited.append(request_id)
        if self.clock is not None:
            self.clock.now += self.wait_cost
        return self.wait_result


def _run(
    *,
    rows,
    config,
    idc=None,
    grants_by_account=None,
    revoke_errors=None,
    clock=None,
    list_active_pages=None,
    pass_index=0,
):
    """Run run_convergence against patched collaborators; returns (result, mocks)."""
    from src.services import sandbox_sweep

    grants_by_account = grants_by_account or {}
    revoke_errors = revoke_errors or {}
    mocks = {}
    with ExitStack() as stack:
        mocks["accounts"] = stack.enter_context(
            patch("src.services.sandbox_sweep.get_accounts_by_provider", return_value=rows)
        )
        stack.enter_context(patch("src.services.sandbox_sweep.get_config_value", side_effect=config.get))
        mocks["get_provider"] = stack.enter_context(
            patch("src.services.sandbox_sweep.get_provider", return_value=idc if idc is not None else MagicMock())
        )
        mocks["list_active"] = stack.enter_context(
            patch(
                "src.services.sandbox_sweep.list_active_grants",
                side_effect=lambda **kw: (list_active_pages or _single_page(grants_by_account))(**kw),
            )
        )

        def fake_revoke(request_id, actor, source, *, client, reason, actor_type):
            error = revoke_errors.get(request_id)
            if error is not None:
                raise error

        mocks["revoke"] = stack.enter_context(patch("src.services.sandbox_sweep.revoke_now", side_effect=fake_revoke))
        mocks["notify"] = stack.enter_context(patch("src.services.sandbox_sweep.notify_operators"))
        kwargs = {"clock": clock} if clock is not None else {}
        kwargs["pass_index"] = pass_index
        result = sandbox_sweep.run_convergence(client=MagicMock(), **kwargs)
    return result, mocks


def _single_page(grants_by_account):
    def page(*, provider, account_id, limit, start_key):
        return grants_by_account.get(account_id, []), None

    return page


def _reasons(mocks):
    return [c.kwargs["reason"] for c in mocks["notify"].call_args_list]


def _details(mocks, reason):
    return [c.kwargs.get("detail") for c in mocks["notify"].call_args_list if c.kwargs["reason"] == reason]


POOL_ROW = {"account_id": ACCOUNT, "cloud_provider": "aws", "sandbox_pool": True, "pool_checked": True}
OTHER_POOL_ROW = {"account_id": OTHER, "cloud_provider": "aws", "sandbox_pool": True, "pool_checked": True}
PLAIN_ROW = {"account_id": "444444444444", "cloud_provider": "aws", "pool_checked": True}
ENFORCE = {
    "sandbox_pool_root_ou_id": ROOT_OU,
    "sandbox_idle_check_mode": "enforce",
    "sandbox_keep_permission_set_arns": [KEEP_ADMIN, KEEP_DOORWAY],
}
REPORT = {**ENFORCE, "sandbox_idle_check_mode": "report"}


# --- sweep_account_grants ---------------------------------------------------


def _sweep(pages, revoke_side_effect=None):
    from src.services.sandbox_sweep import sweep_account_grants

    with (
        patch("src.services.sandbox_sweep.list_active_grants", side_effect=pages) as list_active,
        patch("src.services.sandbox_sweep.revoke_now", side_effect=revoke_side_effect) as revoke,
        patch("src.services.sandbox_sweep.notify_operators") as notify,
    ):
        client = MagicMock()
        result = sweep_account_grants(ACCOUNT, client=client, reason="the sandbox isn't leased")
    return result, list_active, revoke, notify, client


def test_sweep_revokes_only_exact_account_matches():
    pages = [([_grant("r-exact", ACCOUNT), _grant("r-substring", "1222222222223")], None)]

    result, _, revoke, _, client = _sweep(pages)

    assert result == {"revoked": 1, "skipped": 0, "failed": 0}
    revoke.assert_called_once_with(
        "r-exact",
        "sandbox-sweep",
        "sandbox",
        client=client,
        reason="the sandbox isn't leased",
        actor_type="system",
    )


def test_sweep_counts_not_found_as_skipped_and_alerts_on_other_failures():
    pages = [([_grant("r-1", ACCOUNT), _grant("r-2", ACCOUNT), _grant("r-3", ACCOUNT), _grant("r-4", ACCOUNT)], None)]
    errors = {"r-1": NotFound("gone"), "r-2": InvalidState("closed"), "r-3": RuntimeError("boom")}

    result, _, revoke, notify, _ = _sweep(pages, revoke_side_effect=lambda rid, *a, **k: _raise(errors.get(rid)))

    assert result == {"revoked": 1, "skipped": 2, "failed": 1}
    assert revoke.call_count == 4
    notify.assert_called_once()
    assert notify.call_args.kwargs == {"reason": "sandbox_sweep_failed", "detail": f"account {ACCOUNT}, request r-3"}


def _raise(error):
    if error is not None:
        raise error


def test_sweep_pages_until_cursor_is_none():
    cursor = {"status": "approved", "key": {"k": 1}}
    pages = [
        ([], cursor),  # an empty page with a live cursor is normal after post-filtering
        ([_grant("r-1", ACCOUNT)], {"status": "granted", "key": {"k": 2}}),
        ([_grant("r-2", ACCOUNT)], None),
    ]

    result, list_active, _, _, _ = _sweep(pages)

    assert result["revoked"] == 2
    assert [c.kwargs["start_key"] for c in list_active.call_args_list] == [
        None,
        cursor,
        {"status": "granted", "key": {"k": 2}},
    ]
    assert all(
        c.kwargs["account_id"] == ACCOUNT and c.kwargs["limit"] == 100 and c.kwargs["provider"] == "aws"
        for c in list_active.call_args_list
    )


def test_sweep_sends_no_dm_of_its_own():
    """core.grants.revoke owns the single DM; the sweep only passes a human reason."""
    pages = [([_grant("r-1", ACCOUNT)], None)]

    _, _, _, _, client = _sweep(pages)

    client.chat_postMessage.assert_not_called()


# --- the source plumbing ----------------------------------------------------


def test_revoke_accepts_sandbox_source_but_create_request_rejects_it():
    from src.core.requests import _validate_source
    from src.core.sources import REVOKE_ONLY_SOURCES, SOURCES, validate_source

    assert REVOKE_ONLY_SOURCES == frozenset({"sandbox", "scheduler"})
    assert "sandbox" not in SOURCES
    with pytest.raises(ValueError):
        _validate_source("sandbox")
    with pytest.raises(ValueError):
        validate_source("sandbox")


@patch("src.core.grants.get_account")
@patch("src.core.grants.cancel_revocation_schedule")
@patch("src.core.grants.revoke_request_for_actor", return_value=True)
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_end_to_end_with_sandbox_source_sends_one_dm(
    mock_get, mock_get_provider, mock_write, mock_cancel, mock_get_account
):
    from src.core.grants import revoke
    from src.models.request import AccessRequest
    from src.services.notifications import _source_label

    mock_get_account.return_value = {"account_id": ACCOUNT, "account_name": "Pool-1", "cloud_provider": "aws"}
    mock_get.return_value = AccessRequest(
        request_id="r-1",
        user_email="user@example.com",
        slack_user_id="U123",
        account_id=ACCOUNT,
        cloud_provider="aws",
        permission="DevAdminAccess",
        justification="testing",
        status="approved",
        created_at="2026-10-23T00:00:00+00:00",
    )
    mock_get_provider.return_value.revoke_role.return_value = {"success": True}
    client = MagicMock()

    result = revoke(
        "r-1", "sandbox-sweep", "sandbox", client=client, reason="the sandbox isn't leased", actor_type="system"
    )

    assert result.status == "revoked"
    client.chat_postMessage.assert_called_once()
    assert "the sandbox isn't leased" in client.chat_postMessage.call_args.kwargs["text"]
    assert _source_label("sandbox") == "Sandbox"


def test_revoke_still_rejects_other_unknown_sources():
    from src.core.grants import revoke

    with patch("src.core.grants.get_access_request") as mock_get:
        with pytest.raises(ValueError):
            revoke("r-1", "U", "carrier-pigeon", client=MagicMock())
        with pytest.raises(ValueError):
            revoke("r-1", "U", ["sandbox"], client=MagicMock())
    mock_get.assert_not_called()


def test_operator_message_exists_for_stray_assignment():
    from src.services.ops_notify import OPERATOR_MESSAGES

    assert OPERATOR_MESSAGES["sandbox_stray_assignment"] == (
        "An Identity Center assignment the bot did not grant was found on an AWS sandbox pool account."
    )


# --- run_convergence ---------------------------------------------------------


def test_idle_check_is_inert_only_without_root_ou_and_without_marked_rows():
    result, mocks = _run(rows=[PLAIN_ROW], config={})

    assert result == {"accounts": 0, "grants_revoked": 0, "stray_found": 0, "stray_deleted": 0, "mode": "report"}
    mocks["get_provider"].assert_not_called()
    mocks["list_active"].assert_not_called()
    mocks["notify"].assert_not_called()


def test_with_root_ou_and_no_pool_rows_nothing_to_converge():
    result, mocks = _run(rows=[PLAIN_ROW], config=ENFORCE)

    assert result["accounts"] == 0
    mocks["list_active"].assert_not_called()


def test_removing_root_ou_key_still_sweeps_grants_and_strays_on_marked_accounts():
    """F6: the key gates only new OU discovery, never cleanup."""
    idc = FakeIdc({ACCOUNT: [ADMIN_GROUP, STRAY_USER]})
    config = {k: v for k, v in ENFORCE.items() if k != "sandbox_pool_root_ou_id"}

    result, mocks = _run(
        rows=[POOL_ROW, PLAIN_ROW], config=config, idc=idc, grants_by_account={ACCOUNT: [_grant("r-1", ACCOUNT)]}
    )

    assert result["accounts"] == 1
    assert result["grants_revoked"] == 1
    assert result["stray_deleted"] == 1
    assert [d[3] for d in idc.deleted] == ["u-stray"]
    assert _details(mocks, "sandbox_check_incomplete") == ["root OU unset; converging known pool accounts only"]


def test_idle_check_report_mode_deletes_nothing_but_alerts():
    idc = FakeIdc({ACCOUNT: [ADMIN_GROUP, STRAY_USER]})

    result, mocks = _run(rows=[POOL_ROW], config=REPORT, idc=idc)

    assert result == {"accounts": 1, "grants_revoked": 0, "stray_found": 1, "stray_deleted": 0, "mode": "report"}
    assert idc.deleted == []
    assert _reasons(mocks) == ["sandbox_stray_assignment"]
    detail = _details(mocks, "sandbox_stray_assignment")[0]
    assert ACCOUNT in detail and "1" in detail and "report" in detail


@pytest.mark.parametrize("mode", [None, "", "ENFORCE", "enforce ", "dry-run", 5])
def test_unset_or_unknown_mode_means_report(mode):
    idc = FakeIdc({ACCOUNT: [STRAY_USER]})
    config = {**ENFORCE, "sandbox_idle_check_mode": mode}

    result, _ = _run(rows=[POOL_ROW], config=config, idc=idc)

    assert result["mode"] == "report"
    assert idc.deleted == []


def test_idle_check_enforce_mode_keeps_keep_list_permission_sets():
    idc = FakeIdc({ACCOUNT: [ADMIN_GROUP, DOORWAY_GROUP, STRAY_USER]})

    result, mocks = _run(rows=[POOL_ROW], config=ENFORCE, idc=idc)

    assert idc.deleted == [(ACCOUNT, PS_DEV, "USER", "u-stray")]
    assert result["stray_found"] == 1 and result["stray_deleted"] == 1 and result["mode"] == "enforce"
    assert _reasons(mocks) == ["sandbox_stray_assignment"]
    assert "enforce" in _details(mocks, "sandbox_stray_assignment")[0]


def test_idle_check_still_sweeps_bot_grants_in_report_mode():
    idc = FakeIdc({ACCOUNT: [ADMIN_GROUP]})

    result, mocks = _run(rows=[POOL_ROW], config=REPORT, idc=idc, grants_by_account={ACCOUNT: [_grant("r-1", ACCOUNT)]})

    assert result["grants_revoked"] == 1
    assert mocks["revoke"].call_args.args[:3] == ("r-1", "sandbox-sweep", "sandbox")
    assert mocks["revoke"].call_args.kwargs["reason"] == "the sandbox isn't leased"
    assert mocks["revoke"].call_args.kwargs["actor_type"] == "system"


def test_idle_check_sweeps_grants_before_listing_assignments():
    order = []
    idc = FakeIdc({ACCOUNT: [ADMIN_GROUP]})
    original = idc.list_account_assignments_all
    idc.list_account_assignments_all = lambda a: (order.append("list"), original(a))[1]

    def pages(*, provider, account_id, limit, start_key):
        order.append("sweep")
        return [], None

    _run(rows=[POOL_ROW], config=ENFORCE, idc=idc, list_active_pages=pages)

    assert order == ["sweep", "list"]


def test_enforce_waits_for_deletion_and_relists():
    idc = FakeIdc({ACCOUNT: [ADMIN_GROUP, STRAY_USER]})

    result, mocks = _run(rows=[POOL_ROW], config=ENFORCE, idc=idc)

    assert idc.waited == ["del-u-stray"]
    assert idc.list_calls == [ACCOUNT, ACCOUNT]  # initial list, then the confirming re-list
    assert result["stray_deleted"] == 1
    assert "sandbox_sweep_failed" not in _reasons(mocks)


def test_failed_or_timed_out_deletion_alerts_and_is_retried_next_pass():
    idc = FakeIdc({ACCOUNT: [STRAY_USER]}, wait_result=False)

    result, mocks = _run(rows=[POOL_ROW], config=ENFORCE, idc=idc)

    assert result["stray_deleted"] == 0
    failed = _details(mocks, "sandbox_sweep_failed")
    assert len(failed) == 1 and ACCOUNT in failed[0]

    # The (fake) deletion did land, so the next pass finds nothing left to do; had it not, the stray
    # would be found and attempted again (the pass keeps no state of its own).
    idc.assignments[ACCOUNT] = [STRAY_USER]
    idc.wait_result = True
    result, _ = _run(rows=[POOL_ROW], config=ENFORCE, idc=idc)
    assert result["stray_found"] == 1 and result["stray_deleted"] == 1


def test_delete_call_failure_alerts_and_other_strays_still_deleted():
    idc = FakeIdc({ACCOUNT: [STRAY_USER, _assignment("u-two")]}, delete_fails={"u-stray"})

    result, mocks = _run(rows=[POOL_ROW], config=ENFORCE, idc=idc)

    assert [d[3] for d in idc.deleted] == ["u-two"]
    assert result["stray_found"] == 2 and result["stray_deleted"] == 1
    failed = _details(mocks, "sandbox_sweep_failed")
    assert len(failed) == 1 and ACCOUNT in failed[0]


def test_unclean_relist_alerts_even_when_every_wait_succeeded():
    idc = FakeIdc({ACCOUNT: [STRAY_USER]})
    # A new stray appears after the deletes (or the delete did not stick).
    original = idc.delete_account_assignment_raw

    def sticky(account_id, arn, ptype, pid):
        response = original(account_id, arn, ptype, pid)
        idc.assignments[account_id].append(_assignment("u-late"))
        return response

    idc.delete_account_assignment_raw = sticky

    _, mocks = _run(rows=[POOL_ROW], config=ENFORCE, idc=idc)

    failed = _details(mocks, "sandbox_sweep_failed")
    assert len(failed) == 1 and ACCOUNT in failed[0]


def test_idle_check_enforce_refuses_with_empty_keep_list():
    for keep in (None, []):
        idc = FakeIdc({ACCOUNT: [ADMIN_GROUP, STRAY_USER]})
        config = {**ENFORCE, "sandbox_keep_permission_set_arns": keep}

        result, mocks = _run(rows=[POOL_ROW, OTHER_POOL_ROW], config=config, idc=_two(idc))

        assert idc.deleted == []
        assert result["mode"] == "report"
        assert _details(mocks, "sandbox_check_incomplete") == ["keep list empty; enforce refused"]


def _two(idc):
    idc.assignments.setdefault(OTHER, [])
    return idc


def test_idle_check_continues_after_one_account_errors():
    idc = FakeIdc(
        {ACCOUNT: [STRAY_USER], OTHER: [_assignment("u-other")]},
        list_errors={ACCOUNT: ProviderOperationFailed("aws", "list_account_assignments_all", "RuntimeError", None)},
    )

    result, mocks = _run(rows=[POOL_ROW, OTHER_POOL_ROW], config=ENFORCE, idc=idc)

    assert [d[3] for d in idc.deleted] == ["u-other"]
    assert result["accounts"] == 2
    failed = _details(mocks, "sandbox_sweep_failed")
    assert len(failed) == 1 and ACCOUNT in failed[0]


def test_missing_instance_arn_is_a_per_account_failure_not_a_crash():
    """Task 2 review: the IDC listing raises ProviderCredentialsMissing when the instance ARN is unset."""
    idc = FakeIdc(
        {ACCOUNT: [STRAY_USER], OTHER: []},
        list_errors={
            ACCOUNT: ProviderCredentialsMissing("aws", "sso_instance_arn"),
            OTHER: ProviderCredentialsMissing("aws", "sso_instance_arn"),
        },
    )

    result, mocks = _run(rows=[POOL_ROW, OTHER_POOL_ROW], config=ENFORCE, idc=idc)

    assert result["accounts"] == 2
    assert len(_details(mocks, "sandbox_sweep_failed")) == 2
    assert idc.deleted == []


def test_a_grant_sweep_that_raises_alerts_and_the_pass_goes_on():
    idc = FakeIdc({ACCOUNT: [STRAY_USER], OTHER: [ADMIN_GROUP]})

    def pages(*, provider, account_id, limit, start_key):
        if account_id == ACCOUNT:
            raise RuntimeError("table down")
        return [], None

    result, mocks = _run(rows=[POOL_ROW, OTHER_POOL_ROW], config=ENFORCE, idc=idc, list_active_pages=pages)

    assert result["accounts"] == 2
    assert any(ACCOUNT in d for d in _details(mocks, "sandbox_sweep_failed"))
    assert OTHER in idc.list_calls


def test_total_waiting_is_bounded_by_a_real_deadline_across_accounts():
    clock = Clock()
    idc = FakeIdc(
        {ACCOUNT: [STRAY_USER], OTHER: [_assignment("u-other")], "555555555555": [_assignment("u-third")]},
        wait_result=False,
        clock=clock,
        wait_cost=250,  # the first wait alone spends the whole 240 s budget
    )
    rows = [POOL_ROW, OTHER_POOL_ROW, {**POOL_ROW, "account_id": "555555555555"}]

    result, mocks = _run(rows=rows, config=ENFORCE, idc=idc, clock=clock)

    assert idc.waited == ["del-u-stray"]  # no waiting after the budget is spent
    assert [d[3] for d in idc.deleted] == ["u-stray"]  # no new deletes either
    assert result["accounts"] == 3
    budget = [d for d in _details(mocks, "sandbox_check_incomplete") if "budget" in d]
    assert len(budget) == 1  # alerted once, not once per skipped account


def test_wait_receives_the_pass_deadline_and_clock():
    clock = Clock()
    idc = FakeIdc({ACCOUNT: [STRAY_USER]}, clock=clock)
    seen = {}
    original = idc.wait_assignment_deletion

    def spy(request_id, **kwargs):
        seen.update(kwargs)
        return original(request_id, **kwargs)

    idc.wait_assignment_deletion = spy

    _run(rows=[POOL_ROW], config=ENFORCE, idc=idc, clock=clock)

    assert seen["deadline"] == 1000.0 + 240
    assert seen["clock"] is clock


def test_pool_accounts_come_from_marked_rows_only_and_missing_flag_means_not_pool():
    idc = FakeIdc({ACCOUNT: [ADMIN_GROUP]})
    rows = [POOL_ROW, PLAIN_ROW, {"account_id": "666666666666", "cloud_provider": "aws", "sandbox_pool": False}]

    result, _ = _run(rows=rows, config=ENFORCE, idc=idc)

    assert result["accounts"] == 1
    assert idc.list_calls == [ACCOUNT]


def test_budget_clock_starts_before_the_grant_sweep():
    """Time spent revoking counts against the pass: 240 s of the Lambda's 300 s is for the whole run."""
    clock = Clock()
    idc = FakeIdc({ACCOUNT: [STRAY_USER], OTHER: [_assignment("u-other")]})

    def slow_pages(*, provider, account_id, limit, start_key):
        clock.now += 200  # each account's grant sweep is slow
        return [], None

    result, mocks = _run(
        rows=[POOL_ROW, OTHER_POOL_ROW], config=ENFORCE, idc=idc, clock=clock, list_active_pages=slow_pages
    )

    assert idc.deleted == [] and idc.waited == []
    assert result["accounts"] == 2
    budget = [d for d in _details(mocks, "sandbox_check_incomplete") if "budget" in d]
    assert len(budget) == 1


def test_each_account_logs_whether_it_converged_clean(caplog):
    idc = FakeIdc({ACCOUNT: [ADMIN_GROUP], OTHER: [STRAY_USER]})

    with caplog.at_level("INFO"):
        _run(rows=[POOL_ROW, OTHER_POOL_ROW], config=REPORT, idc=idc)

    assert f"account_id={ACCOUNT} clean=True" in caplog.text
    assert f"account_id={OTHER} clean=False" in caplog.text


def test_create_request_and_begin_submission_refuse_the_revoke_only_source():
    from src.core.requests import begin_submission, create_request

    with pytest.raises(ValueError):
        create_request(
            requester_email="u@example.com",
            provider="aws",
            account_id=ACCOUNT,
            role="DevAdminAccess",
            justification="x",
            source="sandbox",
            idempotency_token="t",
        )
    with pytest.raises(ValueError):
        begin_submission(
            request_id="r",
            submission_identity="s",
            slack_user_id="U1",
            provider="aws",
            account_id=ACCOUNT,
            role="DevAdminAccess",
            justification="x",
            source="sandbox",
        )


# --- review fixes: never act on an unconfirmed classification -------------------

UNCHECKED_ROW = {"account_id": ACCOUNT, "cloud_provider": "aws", "sandbox_pool": True, "pool_checked": False}
MISSING_CHECKED_ROW = {"account_id": ACCOUNT, "cloud_provider": "aws", "sandbox_pool": True}


@pytest.mark.parametrize("row", [UNCHECKED_ROW, MISSING_CHECKED_ROW])
def test_flagged_but_unchecked_row_gets_no_revoke_no_delete_and_one_alert(row):
    idc = FakeIdc({ACCOUNT: [STRAY_USER], OTHER: [STRAY_USER]})
    other_unchecked = {**row, "account_id": OTHER}

    result, mocks = _run(
        rows=[row, other_unchecked],
        config=ENFORCE,
        idc=idc,
        grants_by_account={ACCOUNT: [_grant("r-1", ACCOUNT)], OTHER: [_grant("r-2", OTHER)]},
    )

    mocks["revoke"].assert_not_called()
    mocks["list_active"].assert_not_called()
    assert idc.deleted == [] and idc.list_calls == [] and idc.tag_calls == []
    assert result["accounts"] == 0
    alerts = _details(mocks, "sandbox_check_incomplete")
    assert len(alerts) == 1 and ACCOUNT in alerts[0] and OTHER in alerts[0] and "2" in alerts[0]


def test_checked_row_whose_live_confirmation_fails_is_skipped():
    idc = FakeIdc({ACCOUNT: [STRAY_USER], OTHER: [STRAY_USER]}, tag_errors={ACCOUNT}, tagged={OTHER})

    result, mocks = _run(
        rows=[POOL_ROW, OTHER_POOL_ROW],
        config=ENFORCE,
        idc=idc,
        grants_by_account={ACCOUNT: [_grant("r-1", ACCOUNT)]},
    )

    assert idc.list_calls == [OTHER, OTHER]
    assert [d[0] for d in idc.deleted] == [OTHER]
    mocks["revoke"].assert_not_called()
    alerts = _details(mocks, "sandbox_check_incomplete")
    assert len(alerts) == 1 and ACCOUNT in alerts[0] and OTHER not in alerts[0]


def test_checked_row_with_no_tag_and_no_ou_membership_is_skipped():
    idc = FakeIdc({ACCOUNT: [STRAY_USER]}, tagged=set(), ou_pool={OTHER})

    _, mocks = _run(rows=[POOL_ROW], config=ENFORCE, idc=idc, grants_by_account={ACCOUNT: [_grant("r-1", ACCOUNT)]})

    assert idc.deleted == [] and idc.list_calls == []
    mocks["revoke"].assert_not_called()
    assert len(_details(mocks, "sandbox_check_incomplete")) == 1


def test_ou_membership_confirms_when_the_tag_is_gone_and_the_root_ou_is_set():
    idc = FakeIdc({ACCOUNT: [STRAY_USER]}, tagged=set(), ou_pool={ACCOUNT})

    result, mocks = _run(rows=[POOL_ROW], config=ENFORCE, idc=idc)

    assert [d[3] for d in idc.deleted] == ["u-stray"]
    assert "sandbox_sweep_failed" not in _reasons(mocks)
    assert "sandbox_check_incomplete" not in _reasons(mocks)


def test_ou_membership_is_not_consulted_when_the_root_ou_is_unset():
    idc = FakeIdc({ACCOUNT: [STRAY_USER]}, tagged=set(), ou_pool={ACCOUNT})
    config = {k: v for k, v in ENFORCE.items() if k != "sandbox_pool_root_ou_id"}

    _, mocks = _run(rows=[POOL_ROW], config=config, idc=idc)

    assert idc.deleted == []


def test_ou_lookup_failure_skips_an_account_the_tag_does_not_confirm():
    idc = FakeIdc(
        {ACCOUNT: [STRAY_USER]},
        tagged=set(),
        ou_error=ProviderOperationFailed("aws", "list_pool_account_ids", "RuntimeError", None),
    )

    _, mocks = _run(rows=[POOL_ROW], config=ENFORCE, idc=idc)

    assert idc.deleted == []
    assert len(_details(mocks, "sandbox_check_incomplete")) == 1


def test_confirmed_row_is_converged_normally_and_confirmation_precedes_the_grant_sweep():
    order = []
    idc = FakeIdc({ACCOUNT: [STRAY_USER]})
    original = idc.account_has_pool_tag
    idc.account_has_pool_tag = lambda a: (order.append("confirm"), original(a))[1]

    def pages(*, provider, account_id, limit, start_key):
        order.append("sweep")
        return [_grant("r-1", ACCOUNT)], None

    result, _ = _run(rows=[POOL_ROW], config=ENFORCE, idc=idc, list_active_pages=pages)

    assert order == ["confirm", "sweep"]
    assert result["accounts"] == 1 and result["grants_revoked"] == 1 and result["stray_deleted"] == 1


# --- review fixes: the keep list may name a principal ---------------------------

DOORWAY_USER = _assignment("u-holder", KEEP_DOORWAY, "USER")
OTHER_ON_DOORWAY = _assignment("u-intruder", KEEP_DOORWAY, "USER")
DOORWAY_OBJECT = {"permission_set_arn": KEEP_DOORWAY, "principal_type": "USER", "principal_id": "u-holder"}


def _keep_run(keep, assignments):
    idc = FakeIdc({ACCOUNT: assignments})
    result, mocks = _run(rows=[POOL_ROW], config={**ENFORCE, "sandbox_keep_permission_set_arns": keep}, idc=idc)
    return idc, result, mocks


def test_plain_arn_entry_keeps_any_principal_on_that_set():
    idc, _, _ = _keep_run([KEEP_ADMIN, KEEP_DOORWAY], [ADMIN_GROUP, DOORWAY_USER, OTHER_ON_DOORWAY, STRAY_USER])

    assert [d[3] for d in idc.deleted] == ["u-stray"]


def test_object_entry_keeps_only_the_exact_principal():
    idc, _, _ = _keep_run([KEEP_ADMIN, DOORWAY_OBJECT], [ADMIN_GROUP, DOORWAY_USER, OTHER_ON_DOORWAY])

    assert [d[3] for d in idc.deleted] == ["u-intruder"]


def test_object_entry_must_match_principal_type_too():
    group_with_same_id = _assignment("u-holder", KEEP_DOORWAY, "GROUP")

    idc, _, _ = _keep_run([KEEP_ADMIN, DOORWAY_OBJECT], [ADMIN_GROUP, group_with_same_id])

    assert [d[3] for d in idc.deleted] == ["u-holder"]
    assert idc.deleted[0][2] == "GROUP"


def test_plain_form_wins_when_a_set_appears_in_both_forms():
    idc, _, _ = _keep_run([DOORWAY_OBJECT, KEEP_ADMIN, KEEP_DOORWAY], [ADMIN_GROUP, OTHER_ON_DOORWAY])

    assert idc.deleted == []


def test_malformed_keep_entry_refuses_enforce_instead_of_deleting_more():
    for bad in (
        {"permission_set_arn": KEEP_DOORWAY},
        {"permission_set_arn": KEEP_DOORWAY, "principal_type": "ROLE", "principal_id": "x"},
        7,
    ):
        idc, result, mocks = _keep_run([KEEP_ADMIN, bad], [ADMIN_GROUP, STRAY_USER])

        assert idc.deleted == []
        assert result["mode"] == "report"
        assert len(_details(mocks, "sandbox_check_incomplete")) == 1


def test_report_mode_counts_a_foreign_principal_on_an_object_only_set_as_stray():
    idc = FakeIdc({ACCOUNT: [DOORWAY_USER, OTHER_ON_DOORWAY]})
    config = {**REPORT, "sandbox_keep_permission_set_arns": [KEEP_ADMIN, DOORWAY_OBJECT]}

    result, _ = _run(rows=[POOL_ROW], config=config, idc=idc)

    assert result["stray_found"] == 1 and idc.deleted == []


# --- fix round 1 ---------------------------------------------------------------


def test_incomplete_check_message_is_distinct_from_the_revoke_failure_message():
    from src.services.ops_notify import OPERATOR_MESSAGES

    assert OPERATOR_MESSAGES["sandbox_check_incomplete"] == (
        "An AWS sandbox safety check could not finish or was skipped (configuration, classification or time budget). "
        "Pool accounts may not have been cleaned this pass; see the admin DM for the cause."
    )
    assert OPERATOR_MESSAGES["sandbox_check_incomplete"] != OPERATOR_MESSAGES["sandbox_sweep_failed"]


def test_provider_unavailable_alerts_check_incomplete_not_a_revoke_failure():
    from src.services import sandbox_sweep

    with (
        patch("src.services.sandbox_sweep.get_accounts_by_provider", return_value=[POOL_ROW]),
        patch("src.services.sandbox_sweep.get_config_value", side_effect=ENFORCE.get),
        patch("src.services.sandbox_sweep.get_provider", side_effect=RuntimeError("no creds")),
        patch("src.services.sandbox_sweep.list_active_grants") as list_active,
        patch("src.services.sandbox_sweep.notify_operators") as notify,
    ):
        sandbox_sweep.run_convergence(client=MagicMock(), pass_index=0)

    list_active.assert_not_called()
    assert [c.kwargs["reason"] for c in notify.call_args_list] == ["sandbox_check_incomplete"]
    assert "provider unavailable" in notify.call_args.kwargs["detail"]


def test_real_revoke_and_delete_failures_still_use_the_revoke_failure_message():
    idc = FakeIdc({ACCOUNT: [STRAY_USER]}, delete_fails={"u-stray"})

    _, mocks = _run(
        rows=[POOL_ROW],
        config=ENFORCE,
        idc=idc,
        grants_by_account={ACCOUNT: [_grant("r-1", ACCOUNT)]},
        revoke_errors={"r-1": RuntimeError("boom")},
    )

    assert _reasons(mocks).count("sandbox_sweep_failed") == 2
    assert "sandbox_check_incomplete" not in _reasons(mocks)


@pytest.mark.parametrize(
    "bad",
    [
        "ISB-AdminAccess",
        "arn:aws:sso:::permissionSet/ssoins-1/ps-admin/extra",
        "arn:aws:iam::123456789012:role/x",
        "arn:aws:sso:::permissionSet/ssoins-XYZ/ps-1",
        "",
        {
            "permission_set_arn": "ISB-SandboxDoorway",
            "principal_type": "USER",
            "principal_id": "u-holder",
        },
    ],
)
def test_keep_entry_that_is_not_a_permission_set_arn_refuses_enforce(bad):
    idc, result, mocks = _keep_run([KEEP_ADMIN, bad], [ADMIN_GROUP, STRAY_USER])

    assert idc.deleted == []
    assert result["mode"] == "report"
    assert _details(mocks, "sandbox_check_incomplete") == ["keep list invalid; enforce refused"]


@pytest.mark.parametrize(
    "arn",
    [
        "arn:aws:sso:::permissionSet/ssoins-7223abcdef012345/ps-0123456789abcdef",
        "arn:aws-us-gov:sso:::permissionSet/ssoins-7223abcdef012345/ps-0123456789abcdef",
    ],
)
def test_real_shaped_permission_set_arns_are_accepted(arn):
    idc, result, mocks = _keep_run([arn], [_assignment("g", arn, "GROUP"), STRAY_USER])

    assert [d[3] for d in idc.deleted] == ["u-stray"]
    assert result["mode"] == "enforce"
    assert "sandbox_check_incomplete" not in _reasons(mocks)


def test_a_single_arn_string_instead_of_a_list_reports_invalid_not_empty():
    _, _, mocks = _keep_run(KEEP_ADMIN, [STRAY_USER])

    assert _details(mocks, "sandbox_check_incomplete") == ["keep list invalid; enforce refused"]


def test_the_starting_account_rotates_between_passes():
    third = "555555555555"
    rows = [POOL_ROW, OTHER_POOL_ROW, {**POOL_ROW, "account_id": third}]
    starts = []
    for index in (0, 1, 2, 3):
        idc = FakeIdc({ACCOUNT: [], OTHER: [], third: []})
        _run(rows=rows, config=REPORT, idc=idc, pass_index=index)
        starts.append(idc.list_calls[0])

    assert starts == [ACCOUNT, OTHER, third, ACCOUNT]


def test_default_pass_index_is_the_current_fifteen_minute_bucket():
    from src.services import sandbox_sweep

    with patch("src.services.sandbox_sweep.time.time", return_value=900 * 7 + 5):
        assert sandbox_sweep.current_pass_index() == 7
