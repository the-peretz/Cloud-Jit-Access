import copy
import time

import pytest

from src.core.gcp import binding_title, expiry_expression
from src.lanes.gcp import actions
from src.lanes.gcp.actions import LaneRefusal, add_member, list_accounts, list_members, remove_member
from src.lanes.gcp.client import DeadlinePassed, EtagConflict, GcpApiError

RID = "22222222-2222-4222-8222-222222222222"
TITLE = binding_title(RID)
M = "user:new@acme.example"
OWNER = {"role": "roles/owner", "members": ["user:boss@acme.example"]}
FAR = time.monotonic() + 10**9


def expires(hours=2):
    return int(time.time()) + hours * 3600


def tagged(*, role="roles/writer", member=M, epoch=None):
    return {
        "role": role,
        "members": [member],
        "condition": {"title": TITLE, "expression": expiry_expression(epoch)},
    }


def payload(**kw):
    base = {
        "project_id": "proj-abcde",
        "role": "roles/writer",
        "member": M,
        "request_id": RID,
        "expires_epoch": EPOCH,
    }
    return {**base, **kw}


EPOCH = expires()


def remove_payload(**kw):
    return {"project_id": "proj-abcde", "request_id": RID, **kw}


class FakeClient:
    def __init__(self, policy):
        self.policy = copy.deepcopy(policy)
        self.calls = []
        self.written = []
        self.conflict_budget = 0
        self.stored_member = None
        self.projects = []
        self.folders = {}
        self.get_error = None
        self.set_errors = []

    def get_policy(self, project_id):
        self.calls.append("get_policy")
        if self.get_error:
            raise self.get_error
        return copy.deepcopy(self.policy)

    def set_policy(self, project_id, policy):
        self.calls.append("set_policy")
        error = self.set_errors.pop(0) if self.set_errors else None
        if error:
            raise error
        if self.conflict_budget:
            self.conflict_budget -= 1
            raise EtagConflict("conflict", status=409)
        self.written.append(copy.deepcopy(policy))
        stored = copy.deepcopy(policy)
        if self.stored_member:
            for b in stored["bindings"]:
                if b.get("condition", {}).get("title") == TITLE:
                    b["members"] = [self.stored_member]
        self.policy = stored
        return copy.deepcopy(stored)

    def list_projects(self):
        return self.projects

    def list_folders(self):
        return self.folders


@pytest.fixture(autouse=True)
def lane_env(monkeypatch):
    monkeypatch.setenv("GCP_ORGANIZATION_ID", "1")
    monkeypatch.setenv("GCP_WIF_AUDIENCE", "aud")
    monkeypatch.setenv("GCP_SERVICE_ACCOUNT_EMAIL", "sa@x.iam.gserviceaccount.com")
    monkeypatch.setenv("GCP_ALLOWED_MEMBER_DOMAINS", "acme.example, acme.example")
    monkeypatch.setenv("GCP_EXPIRY_CEILING_HOURS", "24")


@pytest.fixture
def make_client(monkeypatch):
    def make(policy=None):
        client = FakeClient(policy if policy is not None else {"version": 1, "etag": "e", "bindings": [OWNER]})
        monkeypatch.setattr(actions, "_client_for", lambda deadline: client)
        return client

    return make


@pytest.fixture
def fake_client(make_client):
    return make_client()


@pytest.fixture
def gcp_on(gcp_flag_state):
    return gcp_flag_state


@pytest.fixture(params=["on"])
def gcp_flag_state_default(request):
    return request.param


@pytest.fixture
def with_binding_client(make_client):
    return make_client({"version": 3, "etag": "e", "bindings": [OWNER, tagged(epoch=EPOCH)]})


def _on(request):
    request.getfixturevalue("gcp_flag_state")


@pytest.fixture(autouse=False)
def flag_on(monkeypatch):
    from src.core import flags, kill_switches

    kill_switches.reset_cache()
    monkeypatch.setenv("FLAG_PROVIDER_GCP", "true")
    monkeypatch.setattr(flags, "_killed", lambda name: False)
    yield
    kill_switches.reset_cache()


@pytest.mark.parametrize(
    "member,ok",
    [
        ("user:User@Acme.Example", True),
        ("user:a@acme.example.evil.com", False),
        ("user:a@evil.com@acme.example", False),
        ("group:x@acme.example", False),
        ("user: a@acme.example", False),
        ("serviceAccount:x@p.iam.gserviceaccount.com", False),
        ("user:a@company.example", False),
        ("user:@acme.example", False),
    ],
)
def test_member_must_be_a_user_on_an_allowed_domain(member, ok, fake_client, flag_on):
    result = add_member(payload(member=member), deadline=FAR)
    assert (result == {"added": False, "refused": "member_refused"}) is (not ok)
    assert fake_client.calls == ([] if not ok else ["get_policy", "set_policy"])


@pytest.mark.parametrize("role", ["roles/owner", "roles/editor", "roles/viewer"])
def test_legacy_basic_roles_are_refused_before_any_google_call(role, fake_client, flag_on):
    assert add_member(payload(role=role), deadline=FAR) == {"added": False, "refused": "role_refused"}
    assert fake_client.calls == []


def test_expiry_beyond_the_ceiling_is_refused(fake_client, flag_on):
    out = add_member(payload(expires_epoch=int(time.time()) + 25 * 3600), deadline=FAR)
    assert out == {"added": False, "refused": "expiry_refused"}
    assert fake_client.calls == []


@pytest.mark.parametrize("fn,kw", [(add_member, {}), (remove_member, {})])
@pytest.mark.parametrize("rid", ["r1", "", None, RID.replace("2", "G", 1), 5])
def test_a_malformed_request_id_is_bad_payload(fn, kw, rid, fake_client, flag_on):
    p = payload(request_id=rid) if fn is add_member else remove_payload(request_id=rid)
    with pytest.raises(LaneRefusal) as e:
        fn(p, deadline=FAR)
    assert e.value.error_code == "bad_payload" and fake_client.calls == []


def test_a_bad_expires_epoch_is_bad_payload(fake_client, flag_on):
    with pytest.raises(LaneRefusal) as e:
        add_member(payload(expires_epoch=True), deadline=FAR)
    assert e.value.error_code == "bad_payload"


def test_blank_settings_are_credentials_missing(fake_client, flag_on, monkeypatch):
    monkeypatch.setenv("GCP_ALLOWED_MEMBER_DOMAINS", " ")
    with pytest.raises(LaneRefusal) as e:
        add_member(payload(), deadline=FAR)
    assert e.value.error_code == "credentials_missing"


@pytest.mark.parametrize("gcp_flag_state", ["never_enabled", "killed"], indirect=True)
def test_add_refused_when_flag_off_or_killed(gcp_flag_state, fake_client):
    with pytest.raises(LaneRefusal) as e:
        add_member(payload(), deadline=FAR)
    assert e.value.error_code == "provider_disabled" and fake_client.calls == []


def test_add_after_expiry_is_grant_expired(fake_client, flag_on):
    with pytest.raises(LaneRefusal) as e:
        add_member(payload(expires_epoch=int(time.time()) - 5), deadline=FAR)
    assert e.value.error_code == "grant_expired" and fake_client.calls == []


def test_add_writes_one_tagged_binding_and_returns_the_stored_member(fake_client, flag_on):
    fake_client.stored_member = "user:primary@acme.example"
    out = add_member(payload(member="user:alias@acme.example"), deadline=FAR)
    assert out == {"added": True, "member": "user:primary@acme.example"}
    assert fake_client.written[0]["bindings"][-1]["condition"]["title"] == TITLE
    assert fake_client.written[0]["version"] == 3


def test_a_repeat_add_writes_nothing(with_binding_client, flag_on):
    assert add_member(payload(), deadline=FAR) == {"added": True, "member": M}
    assert with_binding_client.calls == ["get_policy"]


def test_an_edited_binding_is_refused_without_a_write(make_client, flag_on):
    client = make_client({"version": 3, "bindings": [OWNER, tagged(role="roles/other", epoch=EPOCH)]})
    assert add_member(payload(), deadline=FAR) == {"added": False, "refused": "binding_edited"}
    assert client.calls == ["get_policy"]


def test_a_tagged_binding_with_extra_members_is_edited(make_client, flag_on):
    b = tagged(epoch=EPOCH)
    b["members"].append("user:other@acme.example")
    make_client({"version": 3, "bindings": [OWNER, b]})
    assert add_member(payload(), deadline=FAR) == {"added": False, "refused": "binding_edited"}


def test_etag_conflict_retries_from_a_fresh_read(fake_client, flag_on):
    fake_client.conflict_budget = 2
    assert add_member(payload(), deadline=FAR)["added"] is True
    assert fake_client.calls == ["get_policy", "set_policy"] * 3


def test_etag_conflicts_until_deadline_is_unknown_outcome(fake_client, flag_on):
    fake_client.conflict_budget = 10**9
    with pytest.raises(LaneRefusal) as e:
        add_member(payload(), deadline=time.monotonic() + 0.05)
    assert e.value.error_code == "deadline_passed" and fake_client.written == []


def test_an_add_to_a_policy_without_bindings_writes_exactly_one_binding(make_client, flag_on):
    client = make_client({"version": 1, "etag": "e"})
    assert add_member(payload(), deadline=FAR) == {"added": True, "member": M}
    assert len(client.written) == 1 and len(client.written[0]["bindings"]) == 1
    assert client.written[0]["bindings"][0]["condition"]["title"] == TITLE


def test_a_remove_on_a_policy_without_bindings_is_absent(make_client):
    client = make_client({"version": 1, "etag": "e"})
    out = remove_member(remove_payload(), deadline=FAR)
    assert out["absent"] is True and out["entries"] == [] and "set_policy" not in client.calls


def test_a_list_of_a_policy_without_bindings_is_empty(make_client):
    make_client({"version": 1, "etag": "e"})
    assert list_members({"project_id": "proj-abcde"}, deadline=FAR) == {"entries": []}


def test_a_present_non_list_bindings_is_a_typed_failure_on_add(make_client, flag_on):
    make_client({"version": 1, "etag": "e", "bindings": "x"})
    with pytest.raises(LaneRefusal) as e:
        add_member(payload(), deadline=FAR)
    assert e.value.error_code == "cloud_rejected"


@pytest.mark.parametrize("bad", [None, "x", {}, 7])
def test_a_non_list_bindings_never_crashes_remove_or_list(bad, make_client):
    make_client({"version": 3, "bindings": bad})
    for call in (
        lambda: remove_member(remove_payload(), deadline=FAR),
        lambda: list_members({"project_id": "proj-abcde"}, deadline=FAR),
    ):
        with pytest.raises(LaneRefusal) as e:
            call()
        assert e.value.error_code == "cloud_rejected"


def test_a_stored_policy_that_lost_the_binding_is_a_typed_failure(fake_client, flag_on, monkeypatch):
    monkeypatch.setattr(fake_client, "set_policy", lambda pid, pol: {"bindings": []})
    with pytest.raises(LaneRefusal) as e:
        add_member(payload(), deadline=FAR)
    assert e.value.error_code == "cloud_rejected"


@pytest.mark.parametrize(
    "error,code",
    [
        (GcpApiError(status=503, retryable=True), "cloud_unavailable"),
        (GcpApiError(status=403, retryable=False), "cloud_rejected"),
    ],
)
def test_google_errors_map_to_unavailable_or_rejected(error, code, fake_client, flag_on):
    fake_client.get_error = error
    with pytest.raises(LaneRefusal) as e:
        add_member(payload(), deadline=FAR)
    assert e.value.error_code == code


def test_a_refusal_code_from_the_client_is_a_definite_add_refusal_and_never_for_removes(
    fake_client, flag_on, monkeypatch
):
    monkeypatch.setattr(actions.gcp_client, "refusal_for", lambda exc: "binding_limit")
    fake_client.get_error = GcpApiError(status=400, retryable=False)
    assert add_member(payload(), deadline=FAR) == {"added": False, "refused": "binding_limit"}
    with pytest.raises(LaneRefusal) as e:
        remove_member(remove_payload(), deadline=FAR)
    assert e.value.error_code == "cloud_rejected"


def test_an_unlisted_refusal_code_is_not_a_refusal(fake_client, flag_on, monkeypatch):
    monkeypatch.setattr(actions.gcp_client, "refusal_for", lambda exc: "made_up")
    fake_client.get_error = GcpApiError(status=400)
    with pytest.raises(LaneRefusal):
        add_member(payload(), deadline=FAR)


def test_deadline_passed_from_the_client_is_deadline_passed(fake_client, flag_on):
    fake_client.get_error = DeadlinePassed()
    with pytest.raises(LaneRefusal) as e:
        add_member(payload(), deadline=FAR)
    assert e.value.error_code == "deadline_passed"


def test_a_guard_refusal_is_a_typed_failure_and_writes_nothing(fake_client, flag_on, monkeypatch):
    from src.lanes.gcp.policy import GuardRefused

    def refuse(*a, **k):
        raise GuardRefused("no")

    monkeypatch.setattr(actions, "check_one_binding_change", refuse)
    with pytest.raises(LaneRefusal) as e:
        add_member(payload(), deadline=FAR)
    assert e.value.error_code == "cloud_rejected" and "set_policy" not in fake_client.calls


@pytest.mark.parametrize("gcp_flag_state", ["never_enabled", "killed"], indirect=True)
def test_remove_and_list_run_when_flag_off_or_killed(gcp_flag_state, with_binding_client):
    assert remove_member(remove_payload(), deadline=FAR)["removed"] is True
    assert list_members({"project_id": "proj-abcde"}, deadline=FAR)["entries"]


def test_remove_returns_what_the_binding_held_and_the_list_after(with_binding_client):
    out = remove_member(remove_payload(), deadline=FAR)
    assert out["held"] == {"role": "roles/writer", "members": [M], "expression": expiry_expression(EPOCH)}
    assert out["duplicates"] == 1
    assert all(e["title"] != TITLE for e in out["entries"]) and out["entries"]
    assert with_binding_client.written[0]["version"] == 3


def test_remove_of_an_untagged_list_is_absent_and_writes_nothing(fake_client):
    out = remove_member(remove_payload(), deadline=FAR)
    assert out["absent"] is True and "set_policy" not in fake_client.calls


def test_duplicate_tags_are_removed_one_write_each(make_client):
    client = make_client({"version": 3, "bindings": [OWNER, tagged(epoch=EPOCH), tagged(epoch=EPOCH)]})
    out = remove_member(remove_payload(), deadline=FAR)
    assert out["duplicates"] == 2 and client.calls.count("set_policy") == 2


def test_remove_retries_a_conflict_from_a_fresh_read(with_binding_client):
    with_binding_client.conflict_budget = 1
    out = remove_member(remove_payload(), deadline=FAR)
    assert out["removed"] is True and out["duplicates"] == 1
    assert with_binding_client.calls == ["get_policy", "set_policy"] * 2


def test_confirm_absent_writes_the_read_policy_back_at_version_3(fake_client, monkeypatch):
    monkeypatch.setattr(actions, "CONFIRM_ABSENT_WITH_WRITE", True)
    fake_client.policy["version"] = 1  # Google answers 1 for a policy with no conditional binding
    out = remove_member(remove_payload(), deadline=FAR)
    assert out["absent"] is True
    assert fake_client.written == [{**fake_client.written[0], "version": 3}]
    assert fake_client.written[0]["bindings"] == [OWNER]


def test_confirm_absent_restarts_on_conflict(fake_client, monkeypatch):
    monkeypatch.setattr(actions, "CONFIRM_ABSENT_WITH_WRITE", True)
    fake_client.conflict_budget = 1
    assert remove_member(remove_payload(), deadline=FAR)["absent"] is True
    assert fake_client.calls == ["get_policy", "set_policy"] * 2


def test_oversized_entries_reply_is_a_typed_failure(make_client, monkeypatch):
    monkeypatch.setattr(actions, "MAX_REPLY_BYTES", 50)
    make_client()
    with pytest.raises(LaneRefusal) as e:
        list_members({"project_id": "proj-abcde"}, deadline=FAR)
    assert e.value.error_code == "cloud_rejected"


def test_oversized_entries_after_a_remove_do_not_fail_the_removal(with_binding_client, monkeypatch):
    monkeypatch.setattr(actions, "MAX_REPLY_BYTES", 50)
    out = remove_member(remove_payload(), deadline=FAR)
    assert out["removed"] is True and out["entries"] == [] and out["entries_truncated"] is True


def _project(pid, parent, number="1"):
    return {"project_id": pid, "display_name": pid.upper(), "project_number": number, "parent": parent}


def test_list_accounts_excludes_by_ancestry_at_any_depth(fake_client):
    fake_client.folders = {
        "100": "organizations/1",
        "200": "folders/100",
        "300": "folders/200",
        "400": "organizations/1",
    }
    fake_client.projects = [
        _project("direct-under-org", "organizations/1"),
        _project("deep", "folders/300"),
        _project("in-excluded", "folders/100"),
        _project("under-allowed-folder", "folders/400"),
    ]
    out = list_accounts({"excluded_folder_ids": ["100"]}, deadline=FAR)["accounts"]
    assert [a["account_id"] for a in out] == ["direct-under-org", "under-allowed-folder"]
    assert out[0] == {"account_id": "direct-under-org", "account_name": "DIRECT-UNDER-ORG", "project_number": "1"}


@pytest.mark.parametrize(
    ("display_name", "expected"),
    [
        ("  Talent Acquisition AI Native", "Talent Acquisition AI Native"),
        (" Acme Side-scanner", "Acme Side-scanner"),
        ("Phishcage - 2026 Updated ", "Phishcage - 2026 Updated"),
        ("   ", "padded-proj"),
        ("", "padded-proj"),
        (None, "padded-proj"),
    ],
)
def test_list_accounts_trims_display_names_and_falls_back_to_the_id(fake_client, display_name, expected):
    # The account picker drops any name with surrounding whitespace, so Google's raw display name would hide it.
    project = _project("padded-proj", "organizations/1")
    project["display_name"] = display_name
    fake_client.projects = [project]
    out = list_accounts({"excluded_folder_ids": []}, deadline=FAR)["accounts"]
    assert out == [{"account_id": "padded-proj", "account_name": expected, "project_number": "1"}]


def test_list_accounts_with_an_unknown_parent_fails_whole(fake_client):
    fake_client.projects = [_project("ok", "organizations/1"), _project("lost", "folders/999")]
    with pytest.raises(LaneRefusal) as e:
        list_accounts({"excluded_folder_ids": []}, deadline=FAR)
    assert e.value.error_code == "cloud_rejected"


def test_list_accounts_folder_cycle_fails_whole(fake_client):
    fake_client.folders = {"1": "folders/2", "2": "folders/1"}
    fake_client.projects = [_project("loop", "folders/1")]
    with pytest.raises(LaneRefusal):
        list_accounts({"excluded_folder_ids": []}, deadline=FAR)


def test_list_accounts_needs_a_list(fake_client):
    with pytest.raises(LaneRefusal) as e:
        list_accounts({}, deadline=FAR)
    assert e.value.error_code == "bad_payload"


def test_logs_omit_members_and_policy(caplog, fake_client, flag_on):
    with caplog.at_level("DEBUG"):
        add_member(payload(), deadline=FAR)
    assert "acme.example" not in caplog.text and "roles/" not in caplog.text


@pytest.mark.parametrize(
    "pid", ["a/b-cdef", "../etc-pw", "Upper-case1", "abcd", "a" + "b" * 30, "1abcde", "abcde-", "ab cde", None]
)
def test_a_bad_project_id_is_bad_payload_before_any_google_call(pid, fake_client, flag_on):
    calls = [
        lambda: add_member(payload(project_id=pid), deadline=FAR),
        lambda: remove_member(remove_payload(project_id=pid), deadline=FAR),
        lambda: list_members({"project_id": pid}, deadline=FAR),
    ]
    for call in calls:
        with pytest.raises(LaneRefusal) as e:
            call()
        assert e.value.error_code == "bad_payload"
    assert fake_client.calls == []


@pytest.mark.parametrize(
    "role", ["Roles/Owner", " roles/owner", "roles/owner ", "roles/a b", "roles/", "projects/p/roles/x", "roles/x/y"]
)
def test_a_malformed_role_is_refused_before_any_google_call(role, fake_client, flag_on):
    assert add_member(payload(role=role), deadline=FAR) == {"added": False, "refused": "role_refused"}
    assert fake_client.calls == []


@pytest.mark.parametrize("local", ["a\u200bb", "a\x00b", "a\tb", "a\u00e9b", "a\x7fb"])
def test_a_member_local_part_must_be_printable_ascii(local, fake_client, flag_on):
    out = add_member(payload(member=f"user:{local}@acme.example"), deadline=FAR)
    assert out == {"added": False, "refused": "member_refused"} and fake_client.calls == []


def test_list_accounts_keeps_only_projects_rooted_in_the_configured_organization(fake_client):
    # lane_env sets GCP_ORGANIZATION_ID=1
    fake_client.folders = {"10": "organizations/1", "20": "folders/10", "90": "organizations/2", "91": "folders/90"}
    fake_client.projects = [
        _project("direct", "organizations/1"),
        _project("nested", "folders/20"),
        _project("foreign-direct", "organizations/2"),
        _project("foreign-nested", "folders/91"),
    ]
    out = list_accounts({"excluded_folder_ids": []}, deadline=FAR)["accounts"]
    assert [a["account_id"] for a in out] == ["direct", "nested"]


PRUNE_NOW = int(time.time())
OLD_A = "33333333-3333-4333-8333-333333333333"
OLD_B = "44444444-4444-4444-8444-444444444444"


def leftover(rid, *, age_hours=48, **kw):
    return {
        "role": kw.get("role", "roles/writer"),
        "members": kw.get("members", [M]),
        "condition": {
            "title": binding_title(rid),
            "expression": expiry_expression(PRUNE_NOW - age_hours * 3600),
        },
    }


@pytest.fixture
def prune_on(monkeypatch):
    monkeypatch.setenv("FLAG_LANES_GCP_PRUNE_EXPIRED_BINDINGS", "true")


@pytest.fixture
def at_limit(monkeypatch):
    monkeypatch.setattr(actions.gcp_client, "refusal_for", lambda exc: "binding_limit")


def limited(client, policy, times=1):
    client.policy = copy.deepcopy(policy)
    error = GcpApiError(status=400, retryable=False)
    # ``times`` refusals: the first now, any later one after one (passing) prune write.
    client.set_errors = [error] + ([None, error] * (times - 1))


def uuid(n):
    return f"{n:08d}-0000-4000-8000-000000000000"


def test_binding_limit_with_leftovers_prunes_then_adds(fake_client, flag_on, prune_on, at_limit, caplog):
    limited(fake_client, {"version": 3, "etag": "e", "bindings": [OWNER, leftover(OLD_A), leftover(OLD_B)]})
    with caplog.at_level("INFO"):
        result = add_member(payload(), deadline=FAR)
    assert result["added"] is True
    assert len(fake_client.written) == 3
    assert [len(p["bindings"]) for p in fake_client.written] == [2, 1, 2]
    assert fake_client.written[0]["bindings"] == [OWNER, leftover(OLD_B)]
    assert fake_client.written[1]["bindings"] == [OWNER]
    assert (
        fake_client.written[2]["bindings"][0] == OWNER
        and fake_client.written[2]["bindings"][1]["condition"]["title"] == TITLE
    )
    assert result["pruned"] == 2
    assert "cloud_access.gcp.pruned_expired_binding role=roles/writer count=1" in caplog.text
    assert "cloud_access.gcp.pruned_expired_binding role=roles/writer count=2" in caplog.text
    assert M not in caplog.text and "proj-abcde" not in caplog.text and "acme.example" not in caplog.text


def test_binding_limit_without_leftovers_is_refused_as_today(fake_client, flag_on, prune_on, at_limit):
    limited(fake_client, {"version": 3, "etag": "e", "bindings": [OWNER, leftover(OLD_A, age_hours=2)]})
    assert add_member(payload(), deadline=FAR) == {"added": False, "refused": "binding_limit"}
    assert fake_client.written == []


def test_a_second_binding_limit_is_refused(fake_client, flag_on, prune_on, at_limit):
    limited(fake_client, {"version": 3, "etag": "e", "bindings": [OWNER, leftover(OLD_A)]}, times=2)
    assert add_member(payload(), deadline=FAR) == {"added": False, "refused": "binding_limit", "pruned": 1}
    assert len(fake_client.written) == 1


def test_prune_never_touches_other_members_or_roles(fake_client, flag_on, prune_on, at_limit):
    others = [
        leftover(OLD_A, members=["user:someone@acme.example"]),
        leftover(OLD_B, role="roles/reader"),
        {"role": "roles/writer", "members": [M], "condition": {"title": "human", "expression": expiry_expression(1)}},
        {"role": "roles/writer", "members": [M]},
    ]
    limited(fake_client, {"version": 3, "etag": "e", "bindings": [OWNER, *others]})
    assert add_member(payload(), deadline=FAR) == {"added": False, "refused": "binding_limit"}
    assert fake_client.written == []


def test_prune_is_bounded_per_add(fake_client, flag_on, prune_on, at_limit):
    leftovers = [leftover(uuid(n)) for n in range(7)]
    limited(fake_client, {"version": 3, "etag": "e", "bindings": [OWNER, *leftovers]})
    result = add_member(payload(), deadline=FAR)
    assert result["added"] is True
    assert actions.PRUNE_MAX_PER_ADD == 5
    assert len(fake_client.written) == 5 + 1
    assert fake_client.calls.count("set_policy") == 1 + 5 + 1


def test_an_etag_conflict_while_pruning_rereads_inside_the_bound(fake_client, flag_on, prune_on, at_limit):
    limited(fake_client, {"version": 3, "etag": "e", "bindings": [OWNER, leftover(OLD_A)]})
    fake_client.set_errors.append(EtagConflict("conflict", status=409))
    result = add_member(payload(), deadline=FAR)
    assert result["added"] is True
    assert [len(p["bindings"]) for p in fake_client.written] == [1, 2]


def test_prune_checks_the_deadline_before_each_write(fake_client, flag_on, prune_on, at_limit, monkeypatch):
    limited(fake_client, {"version": 3, "etag": "e", "bindings": [OWNER, leftover(OLD_A), leftover(OLD_B)]})
    real = actions._check_deadline
    seen = {"n": 0}

    def check(deadline):
        seen["n"] += 1
        real(deadline if seen["n"] <= 1 else 0.0)

    monkeypatch.setattr(actions, "_check_deadline", check)
    with pytest.raises(LaneRefusal) as e:
        add_member(payload(), deadline=FAR)
    assert e.value.error_code == "deadline_passed"
    assert fake_client.written == []
    assert fake_client.calls.count("set_policy") == 1


def test_flag_off_never_prunes(fake_client, flag_on, at_limit):
    limited(fake_client, {"version": 3, "etag": "e", "bindings": [OWNER, leftover(OLD_A)]})
    assert add_member(payload(), deadline=FAR) == {"added": False, "refused": "binding_limit"}
    assert fake_client.calls == ["get_policy", "set_policy"]
    assert fake_client.written == []


def test_the_prune_flag_killed_never_prunes(fake_client, flag_on, prune_on, at_limit, monkeypatch):
    from src.core import flags

    monkeypatch.setattr(flags, "_killed", lambda name: name == "lanes.gcp_prune_expired_bindings")
    limited(fake_client, {"version": 3, "etag": "e", "bindings": [OWNER, leftover(OLD_A)]})
    assert add_member(payload(), deadline=FAR) == {"added": False, "refused": "binding_limit"}
    assert fake_client.written == []


def test_remove_never_prunes(make_client, flag_on, prune_on):
    client = make_client({"version": 3, "etag": "e", "bindings": [OWNER, leftover(OLD_A), tagged(epoch=EPOCH)]})
    remove_member(remove_payload(), deadline=FAR)
    assert [len(p["bindings"]) for p in client.written] == [2]
    assert leftover(OLD_A) in client.written[0]["bindings"]


def test_a_deadline_passing_after_one_prune_still_reports_it(
    fake_client, flag_on, prune_on, at_limit, monkeypatch, caplog
):
    limited(fake_client, {"version": 3, "etag": "e", "bindings": [OWNER, leftover(OLD_A), leftover(OLD_B)]})
    real = actions._check_deadline
    seen = {"n": 0}

    def check(deadline):
        seen["n"] += 1
        real(deadline if seen["n"] <= 2 else 0.0)

    monkeypatch.setattr(actions, "_check_deadline", check)
    with caplog.at_level("INFO"), pytest.raises(LaneRefusal) as e:
        add_member(payload(), deadline=FAR)
    assert e.value.error_code == "deadline_passed" and e.value.pruned == 1
    assert len(fake_client.written) == 1
    assert "cloud_access.gcp.pruned_expired_binding role=roles/writer count=1" in caplog.text


def test_a_non_conflict_write_failure_after_one_prune_still_reports_it(
    fake_client, flag_on, prune_on, at_limit, caplog
):
    limited(fake_client, {"version": 3, "etag": "e", "bindings": [OWNER, leftover(OLD_A), leftover(OLD_B)]})
    fake_client.set_errors.append(None)
    fake_client.set_errors.append(GcpApiError(status=403, retryable=False))
    with caplog.at_level("INFO"), pytest.raises(LaneRefusal) as e:
        add_member(payload(), deadline=FAR)
    assert e.value.error_code == "cloud_rejected" and e.value.pruned == 1
    assert "cloud_access.gcp.pruned_expired_binding role=roles/writer count=1" in caplog.text


def test_the_handler_envelope_carries_the_pruned_count(monkeypatch):
    from src import app_lane_gcp

    def boom(payload, *, deadline):
        raise LaneRefusal("cloud_rejected", pruned=2)

    monkeypatch.setitem(app_lane_gcp._HANDLERS, "add_member", boom)
    out = app_lane_gcp.lambda_handler(
        {"v": 1, "action": "add_member", "deadline_ms": int(time.time() * 1000) + 9000}, None
    )
    assert out == {"ok": False, "error_code": "cloud_rejected", "pruned": 2}
