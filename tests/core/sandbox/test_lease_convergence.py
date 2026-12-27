"""``converge_lease`` in an account group: the reconcile table, spend, extension and late discoveries (Plan 2 Task 5c;
spec R3/R4, R7, F5, G2, H1).

Every case is driven the way the queue consumer drives it: one ``converge_lease(..., group="account#<id>")`` call
per delivered message, a fake ISB that answers ``GetLease``, a fake clock passed as ``now=`` and moto behind the
store. Conditional writes name the status that was read, so every "lost condition" case here is a real race.
"""

from datetime import timedelta
from decimal import Decimal

import pytest

from src.core import sandbox_gate
from src.services import dynamo, sandbox_lease_store
from tests.core.sandbox.lease_world import (
    ALICE,
    POOL_ACCOUNT,
    T0,
    IsbError,
    dm_texts,
    holder_dms,
    iso,
    lease,
    lease_world,
    point,
    put_lease,
    queued,
)

ACCOUNT_GROUP = f"account#{POOL_ACCOUNT}"


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override tests/conftest.py's suite-wide "not a pool account" stub with a no-op."""
    yield


@pytest.fixture(autouse=True)
def _stub_covering_grant_query():
    yield


@pytest.fixture(autouse=True)
def _stub_transient_sibling_query():
    yield


@pytest.fixture
def lw(monkeypatch):
    with lease_world(monkeypatch) as world:
        yield world


def _tag(lease_id):
    return f"cab-lease:{lease_id}"


def _on_account(
    world, lease_id="L1", *, status="active", isb_status="Active", pointed=True, expires=None, cost=None, **fields
):
    """A lease that already has its account: the bot row, ISB's lease and (by default) the pointer."""
    expires = expires or T0 + timedelta(days=15)
    isb_lease_id = world.isb.add(
        correlation=_tag(lease_id), status=isb_status, account=POOL_ACCOUNT, expires=expires, cost=cost
    )
    defaults = {
        "account_id": POOL_ACCOUNT,
        "isb_lease_id": isb_lease_id,
        "provision_attempted_at": iso(T0),
        "started_at": iso(T0),
        "expires_at": iso(expires),
        "account_name": "Pool-1",
    }
    if status == "active":
        defaults["activation_audited_at"] = iso(T0)  # a properly activated lease; a test of the backfill passes None
    defaults.update(fields)
    put_lease(lease_id, status=status, **defaults)
    if pointed:
        point(POOL_ACCOUNT, lease_id)
    return isb_lease_id


def _converge(world, lease_id="L1", *, group=ACCOUNT_GROUP, **kwargs):
    from src.core.sandbox import lifecycle

    lifecycle.converge_lease(lease_id, group=group, client=world.client, isb=world.isb, now=world.clock.now, **kwargs)


def _status(lease_id="L1"):
    return lease(lease_id)["status"]


def _roles(world):
    return (dynamo.get_account(POOL_ACCOUNT, consistent=True) or {}).get("available_roles")


def _gate_opens(world):
    return sandbox_gate.require_sandbox_access_allowed("aws", POOL_ACCOUNT, now=world.clock.now)


# --- the reconcile table -----------------------------------------------------------------------------------


def test_provisioning_to_frozen_never_grants_roles_or_ready_notice(lw):
    isb_lease_id = _on_account(lw, status="provisioning", isb_status="Frozen", pointed=False, cost=Decimal("401"))

    _converge(lw)

    row = lease("L1")
    assert row["status"] == "frozen" and row["isb_lease_id"] == isb_lease_id
    assert row["frozen_at"] == iso(lw.clock.now)
    assert sandbox_lease_store.get_account_pointer(POOL_ACCOUNT)["current_lease_id"] == "L1"  # closed and converged
    assert not _roles(lw)  # no roles
    assert lw.provider.assigned == []
    texts = holder_dms(lw)
    assert not any("ready" in text for text in texts)  # no ready notice
    assert any("froze" in text for text in texts)
    assert [reason for reason, _ in lw.alerts()] == ["sandbox_lease_frozen"]
    assert [a["details"]["from_status"] for a in lw.audit_rows("sandbox.lease_frozen")] == ["provisioning"]
    with pytest.raises(Exception):
        _gate_opens(lw)


@pytest.mark.parametrize("status", ["provisioning", "activating", "active"])
def test_a_lease_isb_froze_is_frozen_from_every_open_status(lw, status):
    _on_account(lw, status=status, isb_status="Frozen", pointed=status == "active")

    _converge(lw)

    assert _status() == "frozen"
    assert sandbox_lease_store.get_account_pointer(POOL_ACCOUNT)["current_lease_id"] == "L1"


def test_a_freeze_of_an_unopened_lease_is_refused_while_the_previous_lease_owns_the_account(lw):
    put_lease("L0", status="active", account_id=POOL_ACCOUNT, expires_at=iso(T0 + timedelta(days=1)), reserve=False)
    point(POOL_ACCOUNT, "L0", generation=3)
    _on_account(lw, status="provisioning", isb_status="Frozen", pointed=False)

    _converge(lw)

    assert _status() == "provisioning"  # not mirrored: the account is still L0's
    assert sandbox_lease_store.get_account_pointer(POOL_ACCOUNT)["current_lease_id"] == "L0"
    assert [reason for reason, _ in lw.alerts()] == ["sandbox_freeze_refused"]  # its own reason (M7)


def test_a_frozen_lease_isb_unfroze_is_active_again_and_the_gate_opens(lw):
    _on_account(lw, status="frozen", isb_status="Active", frozen_at=iso(T0))

    _converge(lw)

    row = lease("L1")
    assert row["status"] == "active" and "frozen_at" not in row
    assert _gate_opens(lw) == "L1"
    assert [a["action"] for a in lw.audit_rows("sandbox.lease_unfrozen")] == ["sandbox.lease_unfrozen"]


def test_a_lease_mirrored_frozen_before_it_opened_goes_through_the_activation_gate_when_isb_unfreezes(lw):
    """provisioning -> frozen (mirror) -> ISB active: the lease was NEVER activated, so it is not a plain
    unfreeze. It must pass every step activation does (clean closed pass, drained account) before it is active."""
    isb_lease_id = _on_account(lw, status="provisioning", isb_status="Frozen", pointed=False, started_at=None)
    _converge(lw)
    assert _status() == "frozen" and "started_at" not in lease("L1")
    lw.isb.set(isb_lease_id, status="Active")
    lw.provider.assignments[POOL_ACCOUNT] = [
        {
            "permission_set_arn": "arn:aws:sso:::permissionSet/ssoins-1/ps-d1ff",
            "principal_type": "USER",
            "principal_id": "leftover",
        }
    ]
    lw.provider.in_progress = [["del-9"]]  # a deletion is still running on the account

    lw.clock.advance(minutes=15)
    _converge(lw)

    assert _status() != "active"  # the activation gate has not passed
    assert not _roles(lw)
    with pytest.raises(Exception):
        _gate_opens(lw)
    assert lw.audit_rows("sandbox.lease_unfrozen") == [] and lw.audit_rows("sandbox.lease_activated") == []

    lw.provider.in_progress = [[]]
    lw.clock.advance(minutes=15)
    _converge(lw)

    assert _status() == "active"
    assert [d[3] for d in lw.provider.deleted] == ["leftover"]  # cleaned while closed, before it opened
    assert sandbox_lease_store.get_account_pointer(POOL_ACCOUNT)["current_lease_id"] == "L1"
    assert _gate_opens(lw) == "L1"
    assert _roles(lw)
    assert len(lw.audit_rows("sandbox.lease_activated")) == 1


def test_a_never_activated_frozen_lease_with_an_empty_keep_list_stays_closed(lw):
    isb_lease_id = _on_account(lw, status="provisioning", isb_status="Frozen", pointed=False, started_at=None)
    _converge(lw)
    lw.isb.set(isb_lease_id, status="Active")
    lw.config["sandbox_keep_permission_set_arns"] = []

    lw.clock.advance(minutes=15)
    _converge(lw)

    assert _status() == "frozen"
    assert [reason for reason, _ in lw.alerts()].count("sandbox_activation_refused") == 1
    with pytest.raises(Exception):
        _gate_opens(lw)


def test_an_unfreeze_repoints_an_account_whose_pointer_is_gone(lw):
    """The pointer is the gate's authority. A frozen lease that was active but whose pointer is missing must be
    pointed again by the unfreeze, or the gate would refuse it forever."""
    _on_account(lw, status="frozen", isb_status="Active", frozen_at=iso(T0), pointed=False)

    _converge(lw)

    assert _status() == "active"
    assert sandbox_lease_store.get_account_pointer(POOL_ACCOUNT)["current_lease_id"] == "L1"
    assert _gate_opens(lw) == "L1"


def test_an_active_lease_that_lost_its_activation_audit_is_backfilled_once(lw):
    """I-1: a process killed right after claim(activating -> active) leaves an ``active`` lease that ``activate``
    skips from then on. The ISB-active/bot-active branch writes the audit and the lane tags, fenced by a marker."""
    _on_account(lw, status="active", jira_ref="RND-9", activation_audited_at=None)

    _converge(lw)

    [row] = lw.audit_rows("sandbox.lease_activated")
    assert row["details"]["lease_id"] == "L1"
    assert lw.provider.tags[POOL_ACCOUNT]["sandbox-lease-id"] == "L1"
    assert lw.provider.tags[POOL_ACCOUNT]["sandbox-jira"] == "RND-9"
    assert lease("L1")["activation_audited_at"] == iso(lw.clock.now)

    lw.clock.advance(minutes=15)
    _converge(lw)

    assert len(lw.audit_rows("sandbox.lease_activated")) == 1  # fenced: not again


def test_a_lease_that_already_carries_the_marker_is_not_backfilled(lw):
    _on_account(lw, status="active", activation_audited_at=iso(T0))

    _converge(lw)

    assert lw.audit_rows("sandbox.lease_activated") == [] and lw.provider.tags == {}


def test_the_backfill_marker_is_conditional(lw):
    from unittest.mock import patch

    _on_account(lw, status="active", activation_audited_at=None)
    real = sandbox_lease_store.set_fields
    seen = []

    def spy(lease_id, fields, **kwargs):
        if "activation_audited_at" in fields:
            seen.append(kwargs.get("condition"))
        return real(lease_id, fields, **kwargs)

    with patch.object(sandbox_lease_store, "set_fields", spy):
        _converge(lw)

    assert seen == ["attribute_not_exists(activation_audited_at)"]


def test_a_lease_that_was_activated_before_it_froze_is_a_plain_unfreeze(lw):
    """Contrast: a lease that really was active (it has a ``started_at``) needs no new activation."""
    _on_account(lw, status="frozen", isb_status="Active", frozen_at=iso(T0))

    _converge(lw)

    assert _status() == "active" and lw.audit_rows("sandbox.lease_activated") == []
    assert lw.provider.drain_calls >= 1  # but it still proves no deletion is running before it reopens


@pytest.mark.parametrize("status", ["provisioning", "activating", "active", "frozen"])
def test_every_open_status_ends_when_isb_says_ended(lw, status):
    _on_account(lw, status=status, isb_status="Expired", pointed=status in ("active", "frozen"))

    _converge(lw)

    row = lease("L1")
    assert (row["status"], row["end_reason"]) == ("ended", "expired")
    assert [a["details"]["end_reason"] for a in lw.audit_rows("sandbox.lease_ended")] == ["expired"]
    assert any("ended" in text for text in holder_dms(lw))
    assert sandbox_lease_store.get_holder(ALICE).get("open_lease_id") is None


@pytest.mark.parametrize(
    ("isb_status", "bot_status", "reason"),
    [
        ("BudgetExceeded", "ended", "budget_exceeded"),
        ("UserTerminated", "ended", "terminated"),
        ("ManuallyTerminated", "ended", "admin"),
        ("AccountQuarantined", "ended", "admin"),
        ("ProvisioningFailed", "failed", "provisioning_failed"),
    ],
)
def test_every_terminal_isb_status_maps_through_end_reason(lw, isb_status, bot_status, reason):
    _on_account(lw, status="active", isb_status=isb_status)

    _converge(lw)

    row = lease("L1")
    assert (row["status"], row["end_reason"]) == (bot_status, reason)
    assert len(lw.audit_rows(f"sandbox.lease_{bot_status}")) == 1


def test_a_row_in_ended_or_failed_is_never_moved(lw):
    _on_account(lw, "L1", status="ended", isb_status="Active", end_reason="expired", reserve=False)
    _on_account(lw, "L2", status="failed", isb_status="Active", end_reason="pool_empty", reserve=False, holder="b@x.io")

    _converge(lw, "L1")
    _converge(lw, "L2")

    assert _status("L1") == "ended" and _status("L2") == "failed"
    assert lw.audit_rows("sandbox.lease_unfrozen") == [] and lw.audit_rows("sandbox.lease_activated") == []


def test_pending_isb_leaves_the_bot_lease_alone(lw):
    _on_account(lw, status="provisioning", isb_status="Provisioning", pointed=False)

    _converge(lw)

    assert _status() == "provisioning"
    assert sandbox_lease_store.get_account_pointer(POOL_ACCOUNT) is None


def test_active_and_active_changes_nothing_but_the_spend(lw):
    _on_account(lw, status="active", isb_status="Active", cost=Decimal("12.5"))

    _converge(lw)

    row = lease("L1")
    assert row["status"] == "active"
    assert row["last_spend_usd"] == 12.5 and row["last_spend_at"] == iso(lw.clock.now)
    assert lw.audit_rows("sandbox.lease_activated") == []


def test_older_unfreeze_cannot_reopen_when_isb_says_frozen(lw):
    """An unfreeze trigger that arrives late: convergence reads ISB, which says frozen, so nothing reopens."""
    isb_lease_id = _on_account(lw, status="active", isb_status="Active")
    lw.isb.set(isb_lease_id, status="Frozen")
    _converge(lw)
    assert _status() == "frozen"

    for _ in range(3):  # the old "unfrozen" message, redelivered
        lw.clock.advance(minutes=15)
        _converge(lw)

    assert _status() == "frozen"
    assert lw.audit_rows("sandbox.lease_unfrozen") == []
    with pytest.raises(Exception):
        _gate_opens(lw)


def test_stale_active_observation_cannot_commit_after_newer_freeze(lw):
    """Two runs in FIFO order. The first read ISB as active; before its write lands the world has moved on (the
    lease ended). Its conditional write must refuse, and the second run, reading the newer state, wins."""
    isb_lease_id = _on_account(lw, status="frozen", isb_status="Active", frozen_at=iso(T0))

    def newer_event(_isb_lease_id):
        lw.isb.after_get = None
        # ... between the GetLease and the write: another delivery ended the lease.
        assert sandbox_lease_store.finish(
            "L1", from_statuses={"frozen"}, to_status="ended", end_reason="budget_exceeded"
        )

    lw.isb.after_get = newer_event
    _converge(lw)  # run 1: its stale "active" must not reopen the ended lease

    assert _status() == "ended"
    assert lw.audit_rows("sandbox.lease_unfrozen") == []

    lw.isb.set(isb_lease_id, status="BudgetExceeded")
    _converge(lw)  # run 2: reads the newer state
    assert _status() == "ended" and lease("L1")["end_reason"] == "budget_exceeded"
    with pytest.raises(Exception):
        _gate_opens(lw)


def test_a_stale_freeze_observation_cannot_close_a_lease_that_is_already_ended(lw):
    isb_lease_id = _on_account(lw, status="active", isb_status="Frozen")

    def ended_meanwhile(_isb_lease_id):
        lw.isb.after_get = None
        sandbox_lease_store.finish("L1", from_statuses={"active"}, to_status="ended", end_reason="expired")

    lw.isb.after_get = ended_meanwhile
    _converge(lw)

    assert _status() == "ended"
    assert lw.audit_rows("sandbox.lease_frozen") == []
    assert isb_lease_id


def test_unknown_isb_status_left_untouched_and_alerted(lw):
    isb_lease_id = _on_account(lw, status="active", isb_status="Active")
    lw.isb.wire[isb_lease_id]["status"] = "Teleporting"
    before = lease("L1")

    _converge(lw)

    def settled(row):
        return {key: value for key, value in row.items() if not key.startswith("alert_")}  # the dedupe claim

    assert settled(lease("L1")) == settled(before)
    [(reason, detail)] = lw.alerts()
    assert reason == "sandbox_unknown_isb_status" and "Teleporting" in detail
    assert lw.provider.list_calls == []  # nothing converged on an unknown reading


def test_isb_unavailable_leaves_everything_alone_and_does_not_raise(lw):
    _on_account(lw, status="active")
    lw.isb.fail("get_lease", IsbError("unavailable"))
    before = lease("L1")

    _converge(lw)

    assert lease("L1") == before and lw.alerts() == [] and lw.provider.list_calls == []


def test_isb_unavailable_from_config_leaves_everything_alone(lw):
    from unittest.mock import patch

    from src.core.sandbox import lifecycle

    _on_account(lw, status="active")
    before = lease("L1")
    with patch.object(lifecycle.IsbClient, "from_config", side_effect=IsbError("unavailable", "no config")):
        lifecycle.converge_lease("L1", group=ACCOUNT_GROUP, client=lw.client, now=lw.clock.now)

    assert lease("L1") == before


# --- the account is converged inline, and notices follow -----------------------------------------------


def test_an_active_lease_converges_its_account_open_and_sends_the_ready_notice(lw):
    _on_account(lw, status="active")

    _converge(lw)

    assert _roles(lw)  # the open pass applied the pool roles
    assert any("ready" in text for text in holder_dms(lw))
    assert (lease("L1")["notices"]["ready"]["state"]) == "sent"


def test_a_frozen_lease_closes_its_account_inline(lw):
    isb_lease_id = _on_account(lw, status="active")
    _converge(lw)
    assert _roles(lw)

    lw.isb.set(isb_lease_id, status="Frozen")
    _converge(lw)

    assert _status() == "frozen" and not _roles(lw)


def test_ending_a_lease_revokes_the_grants_on_its_account(lw):
    _on_account(lw, status="active", isb_status="Expired")
    lw.row("req-1", status="approved", lease_id="L1")
    lw.provider.assignments[POOL_ACCOUNT] = [
        {
            "permission_set_arn": "arn:aws:sso:::permissionSet/ssoins-1/ps-admin",
            "principal_type": "USER",
            "principal_id": "user-principal-1",
        }
    ]

    _converge(lw)

    assert _status() == "ended"
    assert [revoke[1] for revoke in lw.provider.revokes] == [POOL_ACCOUNT]
    assert lw.stored("req-1").status in ("revoked", "expired")


def test_a_team_or_ref_outside_the_organizations_tag_alphabet_is_sanitised_not_dropped(lw):
    """Gap review B I-3. Organizations accepts only letters, separators, numbers and ``_ . : / = + - @`` in a tag
    value, and rejects the WHOLE TagResource call otherwise: a team called "R&D" left the previous holder's four
    lane tags on the account (the spend attributed to the wrong person) with only a WARNING."""
    _on_account(lw, status="active", team="R&D", jira_ref="RND#12 (urgent)", activation_audited_at=None)

    _converge(lw)

    assert lw.provider.tags[POOL_ACCOUNT] == {
        "sandbox-team": "R-D",
        "sandbox-holder": ALICE,
        "sandbox-lease-id": "L1",
        "sandbox-jira": "RND-12 -urgent-",
    }


def test_one_key_that_cannot_be_tagged_does_not_drop_the_others(lw, caplog):
    _on_account(lw, status="active", team="Platform", jira_ref="RND-9", activation_audited_at=None)
    real = lw.provider.tag_account

    def tag(account_id, tags):
        if "sandbox-team" in tags:
            raise RuntimeError("AccessDenied")
        real(account_id, tags)

    lw.provider.tag_account = tag

    with caplog.at_level("WARNING"):
        _converge(lw)

    assert lw.provider.tags[POOL_ACCOUNT] == {
        "sandbox-holder": ALICE,
        "sandbox-lease-id": "L1",
        "sandbox-jira": "RND-9",
    }
    assert any("sandbox-team" in message for message in caplog.messages)  # the WARNING names the key


def test_a_value_is_cut_to_256_characters_after_sanitising(lw):
    _on_account(lw, status="active", team="x" * 400, activation_audited_at=None)

    _converge(lw)

    assert lw.provider.tags[POOL_ACCOUNT]["sandbox-team"] == "x" * 256


def test_the_end_of_a_lease_tags_the_account_back_to_the_pool_only_while_the_pointer_names_it(lw):
    _on_account(lw, "L1", status="active", isb_status="Expired")

    _converge(lw, "L1")

    assert lw.provider.tags[POOL_ACCOUNT] == {"sandbox-holder": "pool"}  # nothing else, never sandbox-pool


def test_a_replay_for_an_old_lease_never_overwrites_the_next_holders_tags(lw):
    """L1 ended long ago and L2 holds the account now. A late message for L1 must not touch the account."""
    put_lease("L1", status="ended", reserve=False, account_id=POOL_ACCOUNT, end_reason="expired", pending_notice="1")
    isb_two = _on_account(lw, "L2", status="active", holder="bob@example.com")
    lw.provider.tags[POOL_ACCOUNT] = {"sandbox-holder": "bob@example.com", "sandbox-lease-id": "L2"}
    del isb_two

    _converge(lw, "L1")

    assert lw.provider.tags[POOL_ACCOUNT] == {"sandbox-holder": "bob@example.com", "sandbox-lease-id": "L2"}
    assert lw.provider.assigned == [] and lw.provider.deleted == [] and lw.provider.revokes == []
    assert sandbox_lease_store.get_account_pointer(POOL_ACCOUNT)["current_lease_id"] == "L2"


def test_a_terminal_lease_still_sends_its_notice_in_the_account_group(lw):
    put_lease("L1", status="provisioning", account_id=POOL_ACCOUNT, provision_attempted_at=iso(T0))
    sandbox_lease_store.finish("L1", from_statuses={"provisioning"}, to_status="ended", end_reason="expired")
    point(POOL_ACCOUNT, "L1")

    _converge(lw)

    assert any("ended" in text for text in holder_dms(lw))
    assert "pending_notice" not in lease("L1")


# --- spend ---------------------------------------------------------------------------------------------------


def test_spend_is_stored_as_a_decimal_with_its_time(lw):
    _on_account(lw, status="active", cost=Decimal("173.25"))

    _converge(lw)

    import boto3

    stored = (
        boto3.resource("dynamodb", region_name="us-east-1")
        .Table("test-sandbox-leases")
        .get_item(Key={"pk": "lease#L1"})["Item"]
    )
    assert isinstance(stored["last_spend_usd"], Decimal) and stored["last_spend_usd"] == Decimal("173.25")
    assert stored["last_spend_at"] == iso(lw.clock.now)


def test_a_dropped_threshold_event_is_covered_by_the_stored_spend(lw):
    """No LeaseBudgetThresholdAlert ever arrived: convergence reads the spend and the notice goes out once."""
    _on_account(lw, status="active", cost=Decimal("210"))

    _converge(lw)
    lw.clock.advance(minutes=15)
    _converge(lw)

    assert len([text for text in holder_dms(lw) if "spent about" in text]) == 1


# --- extension (R7) -------------------------------------------------------------------------------------------


def _pending_extension(**overrides):
    extension = {
        "key": "e1",
        "status": "pending",
        "target_expires_at": iso(T0 + timedelta(days=30)),
        "requested_at": iso(T0),
        "attempts": 0,
    }
    extension.update(overrides)
    return extension


def test_extension_patch_sends_utc_z_expiration(lw):
    isb_lease_id = _on_account(lw, status="active")
    sandbox_lease_store.set_fields("L1", {"extension": _pending_extension()})

    _converge(lw)

    assert lw.isb.patched_expirations() == ["2026-11-24T12:00:00Z"]  # whole seconds, UTC, trailing Z
    assert lw.isb.wire[isb_lease_id]["expirationDate"] == "2026-11-24T12:00:00Z"
    assert lease("L1")["extension"]["attempts"] == 1


def test_extension_patch_floors_fractional_seconds_and_converts_to_utc(lw):
    _on_account(lw, status="active")
    target = (T0 + timedelta(days=30, microseconds=987654)).astimezone().isoformat()  # local offset, microseconds
    sandbox_lease_store.set_fields("L1", {"extension": _pending_extension(target_expires_at=target)})

    _converge(lw)

    assert lw.isb.patched_expirations() == ["2026-11-24T12:00:00Z"]


def test_extension_accepted_patch_timeout_confirms_on_next_pass(lw):
    isb_lease_id = _on_account(lw, status="active")
    sandbox_lease_store.set_fields("L1", {"extension": _pending_extension()})
    lw.isb.lose_response("update_expiration")  # ISB applied it; the answer never came back

    _converge(lw)  # ambiguous: left pending
    row = lease("L1")
    assert row["extension"]["status"] == "pending" and row["extension"]["attempts"] == 1
    assert row["expires_at"] == iso(T0 + timedelta(days=15))

    lw.clock.advance(minutes=15)
    _converge(lw)  # reads ISB first: it already reports the target

    row = lease("L1")
    assert row["extension"]["status"] == "confirmed"
    assert row["expires_at"] == iso(T0 + timedelta(days=30))
    assert lw.isb.count("update_expiration") == 1  # never patched again
    assert [a["details"]["expires_at"] for a in lw.audit_rows("sandbox.lease_extended")] == [
        iso(T0 + timedelta(days=30))
    ]
    assert isb_lease_id


def test_a_confirmed_extension_compares_instants_at_whole_seconds(lw):
    isb_lease_id = _on_account(lw, status="active")
    target = T0 + timedelta(days=30, microseconds=400000)
    sandbox_lease_store.set_fields("L1", {"extension": _pending_extension(target_expires_at=iso(target))})
    lw.isb.set(isb_lease_id, expires=T0 + timedelta(days=30))  # ISB: whole seconds

    _converge(lw)

    assert lease("L1")["extension"]["status"] == "confirmed"
    assert lw.isb.count("update_expiration") == 0


def test_extension_is_not_retried_within_two_minutes_of_the_last_attempt(lw):
    _on_account(lw, status="active")
    sandbox_lease_store.set_fields("L1", {"extension": _pending_extension()})
    lw.isb.fail("update_expiration", IsbError("unavailable"), times=2)

    _converge(lw)
    lw.clock.advance(minutes=2)
    _converge(lw)  # exactly two minutes: not older than two minutes yet
    assert lw.isb.count("update_expiration") == 1

    lw.clock.advance(seconds=1)
    _converge(lw)
    assert lw.isb.count("update_expiration") == 2
    assert lease("L1")["extension"]["attempts"] == 2


def test_extension_cancelled_when_lease_freezes(lw):
    isb_lease_id = _on_account(lw, status="active")
    sandbox_lease_store.set_fields("L1", {"extension": _pending_extension()})
    lw.isb.set(isb_lease_id, status="Frozen")

    _converge(lw)

    row = lease("L1")
    assert row["status"] == "frozen" and row["extension"]["status"] == "cancelled"
    assert lw.isb.count("update_expiration") == 0


def test_extension_cancelled_when_lease_ends(lw):
    _on_account(lw, status="active", isb_status="Expired")
    sandbox_lease_store.set_fields("L1", {"extension": _pending_extension()})

    _converge(lw)

    assert lease("L1")["extension"]["status"] == "cancelled"


def test_extension_three_failures_marks_failed(lw):
    _on_account(lw, status="active")
    sandbox_lease_store.set_fields("L1", {"extension": _pending_extension()})
    lw.isb.fail("update_expiration", IsbError("unavailable"), times=3)

    for _ in range(3):
        _converge(lw)
        lw.clock.advance(minutes=3)
    assert lease("L1")["extension"]["status"] == "pending" and lease("L1")["extension"]["attempts"] == 3

    _converge(lw)  # attempts == 3 and ISB still does not report the target

    row = lease("L1")
    assert row["extension"]["status"] == "failed"
    assert lw.isb.count("update_expiration") == 3  # never a fourth
    assert [a["details"]["why"] for a in lw.audit_rows("sandbox.lease_extend_failed")] != []
    assert any("couldn't extend" in text for text in holder_dms(lw))
    assert row["expires_at"] == iso(T0 + timedelta(days=15))  # the lease still ends when it did


def test_a_definite_refusal_fails_the_extension_at_once(lw):
    _on_account(lw, status="active")
    sandbox_lease_store.set_fields("L1", {"extension": _pending_extension()})
    lw.isb.fail("update_expiration", IsbError("rejected", http_status=400))

    _converge(lw)

    assert lease("L1")["extension"]["status"] == "failed"
    assert len(lw.audit_rows("sandbox.lease_extend_failed")) == 1


def test_an_unauthorized_patch_does_not_burn_the_holders_only_extension(lw):
    """Gap review A G-3. A 403 is a configuration or authorization failure, not ISB refusing the new date: the
    extension stays pending (and does not run into the three-attempt cap), ops is told ONCE, and when the
    credential works again the same extension goes through."""
    isb_lease_id = _on_account(lw, status="active")
    sandbox_lease_store.set_fields("L1", {"extension": _pending_extension()})
    lw.isb.fail("update_expiration", IsbError("unauthorized", http_status=403), times=6)

    for _ in range(6):  # more passes than MAX_EXTENSION_ATTEMPTS
        _converge(lw)
        lw.clock.advance(minutes=3)

    row = lease("L1")
    assert row["extension"]["status"] == "pending"
    assert row["extension"]["attempts"] == 0  # no unauthorized attempt was counted
    assert lw.audit_rows("sandbox.lease_extend_failed") == []
    assert not any("couldn't extend" in text for text in holder_dms(lw))
    assert [reason for reason, _ in lw.alerts()] == ["sandbox_isb_unauthorized"]  # once, not once per pass

    _converge(lw)  # the credential works again

    assert lw.isb.wire[isb_lease_id]["expirationDate"] == "2026-11-24T12:00:00Z"
    lw.clock.advance(minutes=3)
    _converge(lw)
    assert lease("L1")["extension"]["status"] == "confirmed"


def test_a_lost_attempt_bump_never_patches(lw):
    from unittest.mock import patch

    _on_account(lw, status="active")
    sandbox_lease_store.set_fields("L1", {"extension": _pending_extension()})
    real = sandbox_lease_store.claim

    def lose_bump(lease_id, **kwargs):
        if "extension.attempts" in (kwargs.get("set_fields") or {}):
            return False  # a repeated delivery bumped it first
        return real(lease_id, **kwargs)

    with patch.object(sandbox_lease_store, "claim", lose_bump):
        _converge(lw)

    assert lw.isb.count("update_expiration") == 0


def test_a_settled_extension_is_left_alone(lw):
    _on_account(lw, status="active")
    sandbox_lease_store.set_fields("L1", {"extension": _pending_extension(status="confirmed", attempts=1)})

    _converge(lw)

    assert lw.isb.count("update_expiration") == 0
    assert lease("L1")["extension"]["status"] == "confirmed"


# --- late discoveries on a terminal lease (F5, R5-7) -----------------------------------------------------------


def test_a_late_tagged_lease_after_a_terminal_lease_is_alerted_once_and_recorded(lw):
    own = _on_account(lw, status="active", isb_status="Expired")
    late = lw.isb.add(correlation=_tag("L1"), status="Active", account="999900001111")

    _converge(lw)  # ends the lease and finds the late one
    lw.clock.advance(minutes=15)
    lease_row = lease("L1")
    from src.core.sandbox import lifecycle

    lifecycle.converge_lease("L1", group=ACCOUNT_GROUP, client=lw.client, isb=lw.isb, now=lw.clock.now)  # again

    orphan_alerts = [(r, d) for r, d in lw.alerts() if r == "sandbox_lease_orphan"]
    assert len(orphan_alerts) == 1 and late in orphan_alerts[0][1]
    assert lease("L1")["orphan_isb_lease_ids"] == [late]
    assert own not in lease("L1")["orphan_isb_lease_ids"]
    assert lease_row["status"] == "ended"
    # the orphan's account is never opened: the pointer never names it
    assert sandbox_lease_store.get_account_pointer("999900001111") is None


def test_a_second_late_lease_is_alerted_on_its_own(lw):
    _on_account(lw, status="active", isb_status="Expired")
    first = lw.isb.add(correlation=_tag("L1"), status="Active", account="999900001111")
    _converge(lw)
    second = lw.isb.add(correlation=_tag("L1"), status="Provisioning")

    _converge(lw)

    details = [d for r, d in lw.alerts() if r == "sandbox_lease_orphan"]
    assert len(details) == 2
    assert first in details[0] and second in details[1]
    assert sorted(lease("L1")["orphan_isb_lease_ids"]) == sorted([first, second])


def test_an_alert_that_was_not_delivered_is_not_recorded_and_is_retried(lw):
    from unittest.mock import patch

    _on_account(lw, status="active", isb_status="Expired")
    late = lw.isb.add(correlation=_tag("L1"), status="Active", account="999900001111")
    with patch("src.core.sandbox.lifecycle.notify_operators", return_value=False):
        _converge(lw)
    assert "orphan_isb_lease_ids" not in lease("L1")

    _converge(lw)

    assert lease("L1")["orphan_isb_lease_ids"] == [late]


def test_a_late_discovery_in_a_lease_group_for_a_lease_that_never_had_an_account(lw):
    put_lease("L1", status="provisioning", provision_attempted_at=iso(T0))
    sandbox_lease_store.finish(
        "L1", from_statuses={"provisioning"}, to_status="failed", end_reason="provisioning_failed"
    )
    late = lw.isb.add(correlation=_tag("L1"), status="Active", account="999900001111")

    _converge(lw, "L1", group="lease#L1")
    _converge(lw, "L1", group="lease#L1")

    details = [d for r, d in lw.alerts() if r == "sandbox_lease_orphan"]
    assert len(details) == 1 and late in details[0]
    assert lease("L1")["orphan_isb_lease_ids"] == [late]


def test_no_alert_for_the_leases_own_isb_lease(lw):
    _on_account(lw, status="active", isb_status="Expired")

    _converge(lw)

    assert [r for r, _ in lw.alerts() if r == "sandbox_lease_orphan"] == []


def test_the_pending_notice_dm_is_the_only_slack_traffic_of_a_quiet_active_pass(lw):
    _on_account(lw, status="active")
    _converge(lw)
    lw.client.chat_postMessage.reset_mock()

    lw.clock.advance(minutes=15)
    _converge(lw)

    assert dm_texts(lw) == [] and queued(lw) == []


# --- a real unfreeze proves the account is quiet first (R5-29) ----------------------------------------------


def test_an_unfreeze_waits_for_a_running_deletion_and_stays_frozen(lw):
    _on_account(lw, status="frozen", isb_status="Active", frozen_at=iso(T0))
    lw.provider.in_progress = [["del-9"]]

    _converge(lw)

    assert _status() == "frozen"
    assert lw.sleeps == [5] * 12
    assert lw.audit_rows("sandbox.lease_unfrozen") == []
    with pytest.raises(Exception):
        _gate_opens(lw)

    lw.provider.in_progress = [[]]
    lw.clock.advance(minutes=15)
    _converge(lw)

    assert _status() == "active"
    assert _gate_opens(lw) == "L1"


def test_an_unfreeze_with_an_unreadable_drain_stays_frozen(lw):
    _on_account(lw, status="frozen", isb_status="Active", frozen_at=iso(T0))
    lw.provider.in_progress_error = RuntimeError("AccessDenied")

    _converge(lw)

    assert _status() == "frozen"


def test_the_unfreeze_claim_is_fenced_on_started_at(lw):
    """Belt: even if a never-activated frozen lease reached ``_unfreeze``, the store refuses ``-> active``."""
    from src.core.sandbox import lifecycle

    _on_account(lw, status="frozen", isb_status="Active", started_at=None, pointed=True)

    lifecycle._unfreeze(lease("L1"), client=lw.client, moment=lw.clock.now)

    assert _status() == "frozen" and lw.audit_rows("sandbox.lease_unfrozen") == []


def test_every_freeze_counts_so_a_second_freeze_notifies_again(lw):
    isb_lease_id = _on_account(lw, status="active")
    for expected in (1, 2):
        lw.isb.set(isb_lease_id, status="Frozen")
        lw.clock.advance(minutes=15)
        _converge(lw)
        assert lease("L1")["freeze_count"] == expected
        lw.isb.set(isb_lease_id, status="Active")
        lw.clock.advance(minutes=15)
        _converge(lw)
        assert _status() == "active"

    assert len([text for text in holder_dms(lw) if "froze" in text]) == 2
    assert [reason for reason, _ in lw.alerts()].count("sandbox_lease_frozen") == 2


# --- repeating alerts are deduplicated per lease per hour (R5-31, M7) --------------------------------------------


def _passes(world, count, *, minutes=15, **kwargs):
    for _ in range(count):
        _converge(world, **kwargs)
        world.clock.advance(minutes=minutes)


def test_an_unknown_isb_status_alerts_once_an_hour(lw):
    isb_lease_id = _on_account(lw, status="active")
    lw.isb.wire[isb_lease_id]["status"] = "Teleporting"

    _passes(lw, 4)  # 0, 15, 30, 45 minutes
    assert [r for r, _ in lw.alerts()] == ["sandbox_unknown_isb_status"]

    _passes(lw, 2)  # 60 and 75 minutes: the window has passed
    assert [r for r, _ in lw.alerts()] == ["sandbox_unknown_isb_status"] * 2


def test_a_missing_isb_lease_alerts_once_an_hour(lw):
    put_lease(
        "L1",
        status="provisioning",
        isb_lease_id="gone-lease",
        account_id=POOL_ACCOUNT,
        provision_attempted_at=iso(T0),
    )

    _passes(lw, 4)

    assert [r for r, _ in lw.alerts()] == ["sandbox_check_incomplete"]


def test_a_refused_activation_alerts_once_an_hour(lw):
    _on_account(lw, status="provisioning", isb_status="Active", pointed=False, started_at=None)
    lw.config["sandbox_keep_permission_set_arns"] = []

    _passes(lw, 4)

    assert [r for r, _ in lw.alerts()] == ["sandbox_activation_refused"]


def test_the_lease_group_unknown_status_alert_names_the_listing_not_the_lease(lw):
    """M8: one unmapped status ANYWHERE in ISB makes the listing fail for every unlinked lease; the alert must not
    blame the lease it happened to be reading for."""
    put_lease("L1", status="provisioning", provision_attempted_at=iso(T0))
    lw.isb.add(user_email="someone@else.io", correlation=None, status="Teleporting")

    _converge(lw, "L1", group="lease#L1")

    [(reason, detail)] = lw.alerts()
    assert reason == "sandbox_unknown_isb_status"
    assert "an ISB lease in the listing" in detail and "Teleporting" in detail


def test_an_ended_status_with_no_end_reason_is_logged_not_silently_called_admin(lw, caplog, monkeypatch):
    """M13: a gap in ``STATUS_END_REASON`` still ends the lease (as ``admin``) but must be visible."""
    from src.services import isb_client

    monkeypatch.setattr(isb_client, "STATUS_END_REASON", {})
    _on_account(lw, status="active", isb_status="Expired")

    _converge(lw)

    assert (_status(), lease("L1")["end_reason"]) == ("ended", "admin")
    assert "no end_reason mapping" in caplog.text and "Expired" in caplog.text
