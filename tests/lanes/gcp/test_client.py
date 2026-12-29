"""Keyless Google client. Bodies are the probe fixtures (tests/lanes/gcp/fixtures/google); sts_token.json and
error_domain_refused.json are synthetic (see the README there)."""

from __future__ import annotations

import io
import json
import logging
import urllib.error
import urllib.parse
from pathlib import Path

import pytest

from src.core import gcp as core_gcp
from src.lanes.gcp import actions
from src.lanes.gcp import client as gcp_client
from src.lanes.gcp.actions import LaneSettings
from src.lanes.gcp.client import (
    MAX_429_ATTEMPTS,
    MAX_PAGES,
    SOCKET_TIMEOUT_SECONDS,
    DeadlinePassed,
    EtagConflict,
    GcpApiError,
    GcpClient,
    refusal_for,
)
from src.services import gcp_end

FIXTURES = Path(__file__).parent / "fixtures" / "google"
SA = "cab-bot@host-proj.iam.gserviceaccount.com"
AUDIENCE = (
    "//iam.googleapis.com/projects/100000000001/locations/global/workloadIdentityPools/cab-aws/providers/cab-lane"
)
SETTINGS = LaneSettings(
    organization_id="100000000032",
    audience=AUDIENCE,
    service_account=SA,
    allowed_domains=("acme.example",),
    ceiling_hours=8,
)
RESOURCE = "cloudresourcemanager.googleapis.com/v3"


def fx(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def body_of(name: str) -> bytes:
    return json.dumps(fx(name)["response"]["body"]).encode()


ACCESS_TOKEN = fx("access_token.json")["response"]["body"]["accessToken"]
FEDERATED = fx("sts_token.json")["response"]["body"]["access_token"]
POLICY = {
    "version": 3,
    "etag": "BwYAAAAAAAA=",
    "bindings": fx("policy_set.json")["request"]["policy"]["bindings"],
}


class FakeResp:
    def __init__(self, body=b"{}", status=200):
        self.status = status
        self._body = body

    def read(self, n=-1):
        return self._body if n < 0 else self._body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeOpener:
    """Pops queued outcomes: FakeResp, a (status, body, headers) tuple (HTTPError), or an exception."""

    def __init__(self, *outcomes):
        self.outcomes = list(outcomes)
        self.requests = []
        self.timeouts = []

    def open(self, req, timeout=None):
        self.requests.append(req)
        self.timeouts.append(timeout)
        out = self.outcomes.pop(0)
        if isinstance(out, BaseException):
            raise out
        if isinstance(out, tuple):
            status, body, headers = out
            raise urllib.error.HTTPError(req.full_url, status, "err", headers or {}, io.BytesIO(body))
        return out


@pytest.fixture(autouse=True)
def fresh_token_cache(monkeypatch):
    monkeypatch.setattr(gcp_client, "_TOKEN", None)
    # access_token.json's expireTime is in the past on the real clock; pin the wall clock just before it.
    monkeypatch.setattr(gcp_client, "_wall", lambda: 1_795_283_600.0)  # 2026-11-21T17:53:20Z


def signer(audience):
    assert audience == AUDIENCE
    return "SIGNED_SUBJECT_TOKEN"


def auth_outcomes():
    return [FakeResp(body_of("sts_token.json")), FakeResp(body_of("access_token.json"))]


def make(*outcomes, auth=True, deadline=1000.0, clock=lambda: 0.0, sleep=lambda s: None):
    opener = FakeOpener(*(auth_outcomes() if auth else []), *outcomes)
    client = GcpClient(SETTINGS, deadline=deadline, opener=opener, clock=clock, sleep=sleep, signer=signer)
    return client, opener


def refused(fixture):
    status = fx(fixture)["response"]["status"]
    client, _ = make((status, body_of(fixture), None))
    with pytest.raises(GcpApiError) as ei:
        client.set_policy("proj-a", POLICY)
    return ei.value


# --- sign-in ---------------------------------------------------------------------------------------


def test_sign_in_exchanges_a_signed_caller_identity_for_a_token():
    client, opener = make(FakeResp(body_of("policy_get.json")))
    client.get_policy("proj-a")
    sts, impersonate, get = opener.requests
    assert sts.full_url == "https://sts.googleapis.com/v1/token"
    sts_body = json.loads(sts.data)
    assert sts_body == {**fx("sts_token.json")["request"], "subjectToken": "SIGNED_SUBJECT_TOKEN"}
    assert sts_body["subjectTokenType"] == "urn:ietf:params:aws:token-type:aws4_request"
    assert (
        impersonate.full_url
        == f"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{SA}:generateAccessToken"
    )
    assert impersonate.get_header("Authorization") == "Bearer " + FEDERATED
    imp_body = json.loads(impersonate.data)
    assert imp_body["scope"] == ["https://www.googleapis.com/auth/cloud-platform"]
    assert get.full_url == f"https://{RESOURCE}/projects/proj-a:getIamPolicy"
    assert get.get_header("Authorization") == "Bearer " + ACCESS_TOKEN


def test_the_default_signer_builds_a_sigv4_get_caller_identity_subject_token(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "session")
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    token = json.loads(urllib.parse.unquote(gcp_client.aws_subject_token(AUDIENCE)))
    assert token["method"] == "POST"
    assert token["url"] == "https://sts.us-east-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15"
    headers = {h["key"].lower(): h["value"] for h in token["headers"]}
    assert headers["x-goog-cloud-target-resource"] == AUDIENCE
    assert headers["host"] == "sts.us-east-1.amazonaws.com"
    assert headers["x-amz-security-token"] == "session"
    assert headers["authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/")
    assert "x-goog-cloud-target-resource" in headers["authorization"]


def test_missing_aws_credentials_fail_without_a_retry(monkeypatch):
    monkeypatch.setattr(gcp_client, "_aws_credentials", lambda: None)
    client = GcpClient(SETTINGS, deadline=1000.0, opener=FakeOpener())
    with pytest.raises(GcpApiError) as ei:
        client.get_policy("proj-a")
    assert ei.value.retryable is False


def test_the_token_is_cached_until_shortly_before_it_expires(monkeypatch):
    wall = [1_795_283_600.0]
    monkeypatch.setattr(gcp_client, "_wall", lambda: wall[0])
    client, opener = make(
        FakeResp(body_of("policy_get.json")),
        FakeResp(body_of("policy_get.json")),
        FakeResp(body_of("policy_get.json")),
        deadline=1e9,
    )
    client.get_policy("proj-a")
    wall[0] += 100.0
    client.get_policy("proj-a")
    assert len(opener.requests) == 4  # one sign-in (2) + two reads
    # expireTime is 2900 s after the pinned wall clock; the refresh margin is 300 s.
    wall[0] = 1_795_283_600.0 + 2900.0 - gcp_client.TOKEN_REFRESH_MARGIN_SECONDS + 1
    opener.outcomes[:0] = auth_outcomes()
    client.get_policy("proj-a")
    assert len(opener.requests) == 7


def test_expiry_follows_the_wall_clock_not_the_monotonic_clock(monkeypatch):
    """A frozen container's monotonic clock lags; only the wall clock may decide that a token is stale."""
    wall = [1_795_283_600.0]
    monkeypatch.setattr(gcp_client, "_wall", lambda: wall[0])
    client, opener = make(FakeResp(body_of("policy_get.json")), FakeResp(body_of("policy_get.json")), deadline=1e9)
    client.get_policy("proj-a")
    wall[0] += 5000.0  # monotonic clock still reads 0.0
    opener.outcomes[:0] = auth_outcomes()
    client.get_policy("proj-a")
    assert len(opener.requests) == 6


def test_a_401_clears_the_token_and_retries_once_with_a_fresh_one():
    client, opener = make((401, b"{}", None), *auth_outcomes(), FakeResp(body_of("policy_get.json")), auth=True)
    # the first sign-in is auth_outcomes() queued by make(); the 401 then forces one more
    assert client.get_policy("proj-a") == fx("policy_get.json")["response"]["body"]
    urls = [r.full_url for r in opener.requests]
    assert urls.count("https://sts.googleapis.com/v1/token") == 2 and len(urls) == 6


def test_two_401s_in_a_row_are_a_plain_non_retryable_error():
    client, opener = make((401, b"{}", None), *auth_outcomes(), (401, b"{}", None))
    with pytest.raises(GcpApiError) as ei:
        client.get_policy("proj-a")
    assert (ei.value.status, ei.value.retryable) == (401, False)
    assert len(opener.requests) == 6 and gcp_client._TOKEN is None


def test_the_401_retry_still_respects_the_deadline():
    calls = [0]

    def clock():
        calls[0] += 1
        return float(calls[0] - 1)  # one send per tick: sts, impersonate, read (401), then the refetch is late

    client, opener = make((401, b"{}", None), deadline=2.5, clock=clock)
    with pytest.raises(DeadlinePassed):
        client.get_policy("proj-a")
    assert len(opener.requests) == 3


def test_the_access_token_lifetime_is_3600_seconds():
    """Ruling R16-2: 3600 s (not the fixture's 300 s, which the 300 s refresh margin would never cache)."""
    client, opener = make(FakeResp(body_of("policy_get.json")))
    client.get_policy("proj-a")
    assert json.loads(opener.requests[1].data)["lifetime"] == "3600s"


def test_token_fetches_count_against_the_deadline():
    client, opener = make(auth=False, deadline=5.0, clock=lambda: 5.0)
    with pytest.raises(DeadlinePassed):
        client.get_policy("proj-a")
    assert opener.requests == []


def test_a_malformed_token_response_is_a_failure_not_a_crash():
    opener = FakeOpener(FakeResp(b'{"nope": 1}'))
    client = GcpClient(SETTINGS, deadline=1000.0, opener=opener, clock=lambda: 0.0, signer=signer)
    with pytest.raises(GcpApiError):
        client.get_policy("proj-a")


# --- policy ------------------------------------------------------------------------------------------


def test_get_policy_always_requests_version_3_and_returns_the_policy():
    client, opener = make(FakeResp(body_of("policy_get.json")))
    assert client.get_policy("proj-a") == fx("policy_get.json")["response"]["body"]
    assert json.loads(opener.requests[-1].data) == {"options": {"requestedPolicyVersion": 3}}
    assert opener.requests[-1].get_method() == "POST"


def test_set_policy_sends_version_3_the_etag_and_the_mask():
    client, opener = make(FakeResp(body_of("policy_set.json")))
    stored = client.set_policy("proj-a", {**POLICY, "version": 1})
    body = json.loads(opener.requests[-1].data)
    assert opener.requests[-1].full_url.endswith("/projects/proj-a:setIamPolicy")
    assert body["updateMask"] == "bindings,etag"
    assert body["policy"]["version"] == 3 and body["policy"]["etag"] == POLICY["etag"]
    assert body["policy"]["bindings"] == POLICY["bindings"]
    assert stored == fx("policy_set.json")["response"]["body"]


@pytest.mark.parametrize("project", ["", "a/b", "proj-a:evil", "../x", "UPPER"])
def test_a_malformed_project_id_is_refused_before_any_request(project):
    client, opener = make()
    with pytest.raises(ValueError):
        client.get_policy(project)
    assert opener.requests == []


def test_an_etag_conflict_fixture_raises_etag_conflict():
    client, _ = make((409, body_of("error_etag_conflict.json"), None))
    with pytest.raises(EtagConflict) as ei:
        client.set_policy("proj-a", POLICY)
    assert ei.value.retryable is False


@pytest.mark.parametrize(
    "fixture,code",
    [
        ("error_user_not_found.json", "user_not_found"),
        ("error_domain_refused.json", "member_refused"),
        ("error_bad_role.json", "role_refused"),
        ("error_condition_not_allowed.json", "role_refused"),
        ("error_binding_limit.json", "binding_limit"),
    ],
)
def test_each_definite_refusal_fixture_maps_to_its_code(fixture, code):
    err = refused(fixture)
    assert refusal_for(err) == code
    assert err.status == 400 and err.retryable is False
    assert "@" not in str(err)  # the Google message carries the member address; the error must not


def test_observed_nonexistent_external_user_is_user_not_found():
    err = refused("observed_nonexistent_external_user.json")
    assert refusal_for(err) == "user_not_found"


def test_an_iam_deny_policy_is_a_plain_non_retryable_error_not_a_refusal_code():
    err = refused("error_deny_policy.json")
    assert (err.status, err.retryable, err.reason) == (403, False, "IAM_PERMISSION_DENIED")
    assert refusal_for(err) is None


def test_an_unrecognised_4xx_is_not_a_refusal_code():
    assert refusal_for(GcpApiError("x", status=400, reason="NEW")) is None
    body = json.dumps({"error": {"code": 400, "message": "Something new.", "status": "INVALID_ARGUMENT"}}).encode()
    client, _ = make((400, body, None))
    with pytest.raises(GcpApiError) as ei:
        client.set_policy("proj-a", POLICY)
    assert refusal_for(ei.value) is None


# --- transport ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "outcome,retryable,status",
    [
        ((500, b"{}", None), True, 500),
        ((503, b"{}", None), True, 503),
        (TimeoutError("t"), True, None),
        (urllib.error.URLError("down"), True, None),
        (FakeResp(b"<html>"), True, None),
        (FakeResp(b"[1]"), True, None),
        ((400, b"{}", None), False, 400),
        ((403, b"not json", None), False, 403),
        ((404, b"{}", None), False, 404),
    ],
)
def test_5xx_timeout_and_bad_body_are_retryable_4xx_is_not(outcome, retryable, status):
    client, _ = make(outcome)
    with pytest.raises(GcpApiError) as ei:
        client.get_policy("proj-a")
    assert ei.value.retryable is retryable and ei.value.status == status


def test_429_retries_inside_the_deadline():
    slept = []
    client, opener = make((429, b"{}", {"Retry-After": "2"}), FakeResp(body_of("policy_get.json")), sleep=slept.append)
    client.get_policy("proj-a")
    assert slept == [2.0] and len(opener.requests) == 4


def test_429_gives_up_after_the_attempt_cap_as_retryable():
    client, opener = make(*[(429, b"{}", None)] * MAX_429_ATTEMPTS)
    with pytest.raises(GcpApiError) as ei:
        client.get_policy("proj-a")
    assert ei.value.retryable is True and ei.value.status == 429
    assert len(opener.requests) == 2 + MAX_429_ATTEMPTS


def test_a_429_wait_that_would_pass_the_deadline_stops():
    client, _ = make((429, b"{}", {"Retry-After": "10"}), deadline=5.0)
    with pytest.raises(DeadlinePassed):
        client.get_policy("proj-a")


def test_deadline_checked_before_each_send():
    now = [0.0]

    def clock():
        return now[0]

    client, opener = make(FakeResp(body_of("policy_get.json")), deadline=10.0, clock=clock)
    client.get_policy("proj-a")
    sent = len(opener.requests)
    now[0] = 10.0
    with pytest.raises(DeadlinePassed):
        client.get_policy("proj-a")
    assert len(opener.requests) == sent


def test_the_socket_timeout_is_capped_by_the_time_left():
    client, opener = make(FakeResp(body_of("policy_get.json")), deadline=2.5)
    client.get_policy("proj-a")
    assert opener.timeouts == [2.5, 2.5, 2.5]
    client, opener = make(FakeResp(body_of("policy_get.json")))
    client.get_policy("proj-a")
    assert set(opener.timeouts) == {SOCKET_TIMEOUT_SECONDS}


def test_redirects_are_refused():
    handler = gcp_client._NoRedirect()
    assert handler.redirect_request(None, None, 302, "Found", {}, "https://elsewhere.invalid/") is None
    client, _ = make((302, b"", {"Location": "https://elsewhere.invalid/"}))
    with pytest.raises(GcpApiError) as ei:
        client.get_policy("proj-a")
    assert ei.value.status == 302 and ei.value.retryable is False


def test_an_oversized_response_is_a_retryable_failure(monkeypatch):
    monkeypatch.setattr(gcp_client, "MAX_RESPONSE_BYTES", 10)
    client, _ = make(FakeResp(b"{" + b" " * 20 + b"}"))
    with pytest.raises(GcpApiError) as ei:
        client.get_policy("proj-a")
    assert ei.value.retryable is True


# --- listing -----------------------------------------------------------------------------------------


def test_projects_follow_every_page_and_keep_only_active_ones():
    page1 = fx("projects_search_page1.json")["response"]["body"]
    page2 = {"projects": [{**page1["projects"][0], "projectId": "proj-d", "name": "projects/9", "state": "ACTIVE"}]}
    client, opener = make(FakeResp(json.dumps(page1).encode()), FakeResp(json.dumps(page2).encode()))
    projects = client.list_projects()
    assert [p["project_id"] for p in projects] == ["proj-a", "proj-b", "proj-d"]  # proj-c is DELETE_REQUESTED
    assert projects[0] == {
        "project_id": "proj-a",
        "display_name": "project 1",
        "project_number": "100000000027",
        "parent": "folders/100000000028",
    }
    first, second = opener.requests[2:]
    assert first.full_url.startswith(f"https://{RESOURCE}/projects:search?")
    assert "pageToken" not in first.full_url and "pageToken=NEXT_PAGE_TOKEN" in second.full_url


def test_folders_map_id_to_parent_across_pages():
    page1 = fx("folders_search.json")["response"]["body"]
    page2 = {"folders": [{"name": "folders/7", "parent": "folders/100000000033"}]}
    client, opener = make(FakeResp(json.dumps(page1).encode()), FakeResp(json.dumps(page2).encode()))
    assert client.list_folders() == {
        "100000000033": "organizations/100000000032",
        "100000000030": "organizations/100000000032",
        "100000000034": "organizations/100000000032",
        "7": "folders/100000000033",
    }
    assert opener.requests[2].full_url.startswith(f"https://{RESOURCE}/folders:search?")


def test_a_listing_with_endless_distinct_pages_fails_at_the_page_cap():
    pages = [FakeResp(json.dumps({"projects": [], "nextPageToken": f"T{i}"}).encode()) for i in range(MAX_PAGES + 5)]
    client, opener = make(*pages)
    with pytest.raises(GcpApiError, match="page cap"):
        client.list_projects()
    assert len(opener.requests) == 2 + MAX_PAGES


def test_a_repeated_page_token_fails_the_listing():
    page = json.dumps({"projects": [], "nextPageToken": "T"}).encode()
    client, _ = make(*[FakeResp(page) for _ in range(3)])
    with pytest.raises(GcpApiError, match="repeated"):
        client.list_projects()


def test_a_failing_page_fails_the_whole_listing():
    page1 = fx("projects_search_page1.json")["response"]["body"]
    client, _ = make(FakeResp(json.dumps(page1).encode()), (500, b"{}", None))
    with pytest.raises(GcpApiError) as ei:
        client.list_projects()
    assert ei.value.retryable is True


def test_a_malformed_listing_entry_fails():
    client, _ = make(FakeResp(b'{"projects": [{"state": "ACTIVE", "parent": "organizations/1"}]}'))
    with pytest.raises(GcpApiError):
        client.list_projects()


# --- logging -----------------------------------------------------------------------------------------


def test_no_token_or_member_is_logged(caplog):
    caplog.set_level(logging.DEBUG)
    client, _ = make(
        FakeResp(body_of("policy_get.json")),
        (400, body_of("error_user_not_found.json"), None),
        (500, b"secret-body", None),
    )
    client.get_policy("proj-a")
    for call in (lambda: client.set_policy("proj-a", POLICY), lambda: client.get_policy("proj-a")):
        with pytest.raises(GcpApiError):
            call()
    text = caplog.text + "".join(r.getMessage() for r in caplog.records)
    for secret in (ACCESS_TOKEN, FEDERATED, "nobody@acme.example", "pilot@acme.example", "secret-body"):
        assert secret not in text




def test_p7_an_abandoned_write_is_applied_so_the_add_window_stays_120_seconds():
    """P7: 4 of 5 abandoned writes were visible within 1 s (writes take 1.2-1.9 s); 120 s covers it."""
    assert core_gcp.ADD_WINDOW_SECONDS == 120


def test_p6_reads_reflect_writes_at_once_so_absent_is_not_confirmed_with_a_write():
    """P6: 10 of 10 writes and 10 of 10 removals were visible to the next read with the same etag."""
    assert actions.CONFIRM_ABSENT_WITH_WRITE is False


def test_p5_google_keeps_expired_conditional_bindings_so_absence_always_alerts():
    """P5: a 60 s binding and a past-dated one were both still listed ~3 minutes after expiry."""
    assert gcp_end.ABSENT_ALERT_ONLY_BEFORE_EXPIRY is False


def test_p8_the_eight_second_cap_stands():
    """P8 (partial): read ~1.1 s + write ~1.7 s + generateAccessToken 0.24 s; STS unmeasured until P1."""
    assert SOCKET_TIMEOUT_SECONDS == 4.0


def test_a_visible_project_without_a_parent_is_skipped_not_a_listing_failure():
    body = {"projects": [{"projectId": "orphan", "name": "projects/5", "state": "ACTIVE"}]}
    client, _ = make(FakeResp(json.dumps(body).encode()))
    assert client.list_projects() == []


# --- unclassified refusals ---------------------------------------------------------------------------


def _google_error(message, status_text="INVALID_ARGUMENT"):
    return json.dumps({"error": {"code": 400, "message": message, "status": status_text}}).encode()


def _set_policy_outcome(outcome):
    client, _ = make(outcome)
    with pytest.raises(GcpApiError) as ei:
        client.set_policy("proj-a", POLICY)
    return ei.value


def test_an_unrecognised_400_is_logged_with_status_and_reason_only(caplog):
    caplog.set_level(logging.WARNING)
    error = _set_policy_outcome((400, _google_error("Something new about user x@y"), None))
    assert error.refusal is None
    assert "lane.gcp.unclassified_refusal status=400 reason=INVALID_ARGUMENT method=POST" in caplog.text
    assert "x@y" not in caplog.text and "Something new" not in caplog.text and "proj-a" not in caplog.text


def test_the_logged_reason_is_sanitised_and_capped(caplog):
    caplog.set_level(logging.WARNING)
    _set_policy_outcome((400, _google_error("odd", "bad reason@x" + "z" * 100), None))
    line = next(r.getMessage() for r in caplog.records if "unclassified_refusal" in r.getMessage())
    assert "reason=bad?reason?x" + "z" * 52 + " method=POST" in line


def test_an_unclassified_refusal_without_a_reason_logs_none(caplog):
    caplog.set_level(logging.WARNING)
    _set_policy_outcome((400, b"not json", None))
    assert "lane.gcp.unclassified_refusal status=400 reason=none method=POST" in caplog.text


def test_a_recognised_refusal_is_not_logged_as_unclassified(caplog):
    caplog.set_level(logging.WARNING)
    assert refused("error_user_not_found.json").refusal is not None
    assert "unclassified_refusal" not in caplog.text


def test_a_500_and_a_409_are_not_logged_as_unclassified(caplog):
    caplog.set_level(logging.WARNING)
    _set_policy_outcome((500, _google_error("boom", "INTERNAL"), None))
    client, _ = make((409, _google_error("etag", "ABORTED"), None), auth=False)
    with pytest.raises(GcpApiError):
        client.set_policy("proj-a", POLICY)
    assert "unclassified_refusal" not in caplog.text


def test_a_401_recovered_by_call_is_not_logged_as_unclassified(caplog):
    caplog.set_level(logging.WARNING)
    client, _ = make(
        (401, _google_error("expired", "UNAUTHENTICATED"), None),
        *auth_outcomes(),
        FakeResp(body_of("policy_get.json")),
    )
    client.get_policy("proj-a")
    assert "unclassified_refusal" not in caplog.text


def test_a_token_exchange_400_is_not_logged_as_unclassified(caplog):
    caplog.set_level(logging.WARNING)
    client, _ = make(auth=False, *[(400, _google_error("bad grant", "invalid_grant"), None)])
    with pytest.raises(GcpApiError):
        client.get_policy("proj-a")
    assert "unclassified_refusal" not in caplog.text


def test_a_403_is_not_logged_as_unclassified(caplog):
    caplog.set_level(logging.WARNING)
    _set_policy_outcome((403, _google_error("gone", "PERMISSION_DENIED"), None))
    assert "unclassified_refusal" not in caplog.text
