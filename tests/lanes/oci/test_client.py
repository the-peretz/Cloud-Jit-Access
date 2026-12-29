"""Signed identity-domain SCIM client. Fixtures are probe-shaped (see fixtures/scim)."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import io
import json
import logging
import urllib.error
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from src.lanes.oci import client as oci_client
from src.lanes.oci.client import (
    MAX_429_ATTEMPTS,
    SOCKET_TIMEOUT_SECONDS,
    DeadlinePassed,
    OciApiError,
    OciCredentials,
    OciScimClient,
    sign_request,
    signing_string,
)

FIXTURES = Path(__file__).parent / "fixtures" / "scim"
DOMAIN = "https://idcs-placeholder.identity.oraclecloud.invalid"
NOW = datetime(2014, 1, 5, 21, 31, 40, tzinfo=timezone.utc)


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def creds(rsa_key):
    pem = rsa_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode()
    return OciCredentials(
        tenancy_ocid="ocid1.tenancy.oc1..placeholder",
        user_ocid="ocid1.user.oc1..placeholder",
        fingerprint="aa:bb:cc:dd",
        private_key=pem,
        domain_url=DOMAIN,
    )


class FakeResp:
    def __init__(self, status=200, body=b"{}", headers=None):
        self.status = status
        self._body = body
        self.headers = headers or {}

    def read(self, n=-1):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeOpener:
    """Pops queued outcomes: FakeResp, an int status (HTTPError), or an exception."""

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


def make_client(creds, opener, *, deadline=1000.0, clock=lambda: 0.0, sleep=lambda s: None):
    return OciScimClient(creds, deadline=deadline, opener=opener, sleep=sleep, clock=clock)


# --- signing -------------------------------------------------------------------------------------


def test_signing_string_get_matches_oracle_example():
    # Oracle "Request Signatures" page, GET example (line breaks the page inserts are removed).
    url = (
        "https://iaas.us-phoenix-1.oraclecloud.com/20160918/instances"
        "?availabilityDomain=Pjwf%3A%20PHX-AD-1"
        "&compartmentId=ocid1.compartment.oc1..aaaaaaaam3we6vgnherjq5q2idnccdflvjsnog7mlr6rtdb25gilchfeyjxa"
        "&displayName=TeamXInstances"
        "&volumeId=ocid1.volume.oc1.phx.abyhqljrgvttnlx73nmrwfaux7kcvzfs3s66izvxf2h4lgvyndsdsnoiwr5q"
    )
    expected = (
        "date: Thu, 05 Jan 2014 21:31:40 GMT\n"
        "(request-target): get /20160918/instances?availabilityDomain=Pjwf%3A%20PHX-AD-1"
        "&compartmentId=ocid1.compartment.oc1..aaaaaaaam3we6vgnherjq5q2idnccdflvjsnog7mlr6rtdb25gilchfeyjxa"
        "&displayName=TeamXInstances"
        "&volumeId=ocid1.volume.oc1.phx.abyhqljrgvttnlx73nmrwfaux7kcvzfs3s66izvxf2h4lgvyndsdsnoiwr5q\n"
        "host: iaas.us-phoenix-1.oraclecloud.com"
    )
    headers = {"date": "Thu, 05 Jan 2014 21:31:40 GMT", "host": "iaas.us-phoenix-1.oraclecloud.com"}
    assert signing_string("GET", url, headers, ["date", "(request-target)", "host"]) == expected


def test_signing_string_post_matches_oracle_example():
    headers = {
        "date": "Thu, 05 Jan 2014 21:31:40 GMT",
        "host": "iaas.us-phoenix-1.oraclecloud.com",
        "content-length": "316",
        "content-type": "application/json",
        "x-content-sha256": "V9Z20UJTvkvpJ50flBzKE32+6m2zJjweHpDMX/U4Uy0=",
    }
    names = ["date", "(request-target)", "host", "content-length", "content-type", "x-content-sha256"]
    assert signing_string(
        "POST", "https://iaas.us-phoenix-1.oraclecloud.com/20160918/volumeAttachments", headers, names
    ) == (
        "date: Thu, 05 Jan 2014 21:31:40 GMT\n"
        "(request-target): post /20160918/volumeAttachments\n"
        "host: iaas.us-phoenix-1.oraclecloud.com\n"
        "content-length: 316\n"
        "content-type: application/json\n"
        "x-content-sha256: V9Z20UJTvkvpJ50flBzKE32+6m2zJjweHpDMX/U4Uy0="
    )


def test_signing_string_patch_includes_body_headers(creds):
    body = b'{"a":1}'
    h = sign_request("PATCH", DOMAIN + "/admin/v1/Groups/g", {}, body, creds, now=NOW)
    names = h["authorization"].split('headers="')[1].split('"')[0].split()
    assert names == ["date", "(request-target)", "host", "content-length", "content-type", "x-content-sha256"]
    assert h["content-length"] == str(len(body))
    assert h["x-content-sha256"] == base64.b64encode(hashlib.sha256(body).digest()).decode()
    assert h["content-type"] == "application/json"


def test_get_signs_only_generic_headers(creds):
    h = sign_request("GET", DOMAIN + "/admin/v1/Users", {}, None, creds, now=NOW)
    names = h["authorization"].split('headers="')[1].split('"')[0].split()
    assert names == ["date", "(request-target)", "host"]
    assert h["date"] == "Sun, 05 Jan 2014 21:31:40 GMT"


def test_authorization_header_shape(creds):
    auth = sign_request("GET", DOMAIN + "/admin/v1/Users", {}, None, creds, now=NOW)["authorization"]
    assert auth.startswith("Signature ")
    assert 'version="1"' in auth
    assert 'keyId="ocid1.tenancy.oc1..placeholder/ocid1.user.oc1..placeholder/aa:bb:cc:dd"' in auth
    assert 'algorithm="rsa-sha256"' in auth
    assert 'signature="' in auth


def test_signature_verifies_with_public_key(creds, rsa_key):
    body = b'{"x": 1}'
    h = sign_request("PATCH", DOMAIN + "/admin/v1/Groups/g?a=b", {}, body, creds, now=NOW)
    sig = base64.b64decode(h["authorization"].split('signature="')[1].rstrip('"'))
    names = h["authorization"].split('headers="')[1].split('"')[0].split()
    msg = signing_string("PATCH", DOMAIN + "/admin/v1/Groups/g?a=b", h, names).encode()
    rsa_key.public_key().verify(sig, msg, padding.PKCS1v15(), hashes.SHA256())


# --- credentials / errors ------------------------------------------------------------------------


def test_private_key_never_in_logs_or_repr(creds, caplog):
    caplog.set_level(logging.DEBUG)
    assert "BEGIN" not in repr(creds)
    assert creds.private_key not in repr(creds)
    assert dataclasses.is_dataclass(creds)
    opener = FakeOpener((500, b"{}", None), FakeResp(200, b"{}"))
    c = make_client(creds, opener)
    with pytest.raises(OciApiError):
        c.get_user("user-id-1")
    c.get_user("user-id-1")
    text = caplog.text
    body = creds.private_key.splitlines()[1]
    assert body not in text and "BEGIN" not in text and "user-id-1" not in text


def test_5xx_and_timeout_are_retryable_4xx_not(creds):
    for outcome, retryable, status in [
        ((500, b"{}", None), True, 500),
        ((503, b"{}", None), True, 503),
        (TimeoutError("t"), True, None),
        (urllib.error.URLError("down"), True, None),
        ((400, b"{}", None), False, 400),
        ((404, b"{}", None), False, 404),
    ]:
        c = make_client(creds, FakeOpener(outcome))
        with pytest.raises(OciApiError) as ei:
            c.get_user("u")
        assert ei.value.retryable is retryable
        assert ei.value.status == status


def test_error_carries_scim_type(creds):
    c = make_client(creds, FakeOpener((409, b'{"scimType":"uniqueness"}', None)))
    with pytest.raises(OciApiError) as ei:
        c.get_user("u")
    assert ei.value.scim_type == "uniqueness"


# --- reads ---------------------------------------------------------------------------------------


def test_iter_users_paginates_until_total(creds):
    opener = FakeOpener(FakeResp(200, fixture("users_page1.json")), FakeResp(200, fixture("users_page2.json")))
    users = list(make_client(creds, opener).iter_users())
    assert [u["id"] for u in users] == ["user-id-1", "user-id-2", "user-id-3"]
    assert len(opener.requests) == 2
    assert "count=100" in opener.requests[0].full_url and "startIndex=1" in opener.requests[0].full_url
    assert "startIndex=3" in opener.requests[1].full_url
    assert opener.requests[0].get_method() == "GET"
    assert opener.requests[0].full_url.startswith(DOMAIN + "/admin/v1/Users?")


def _users_body(**fields):
    return FakeResp(200, json.dumps(fields).encode())


def test_iter_users_requests_100_per_page(creds):
    opener = FakeOpener(_users_body(totalResults=1, startIndex=1, Resources=[{"id": "u1"}]))
    list(make_client(creds, opener).iter_users())
    assert "count=100" in opener.requests[0].full_url


def test_iter_users_empty_page_before_total_raises(creds):
    first = _users_body(totalResults=3, startIndex=1, Resources=[{"id": "u1"}])
    empty = _users_body(totalResults=3, startIndex=2, Resources=[])
    with pytest.raises(OciApiError) as ei:
        list(make_client(creds, FakeOpener(first, empty)).iter_users())
    assert ei.value.retryable


def test_iter_users_empty_first_page_with_nonzero_total_raises(creds):
    opener = FakeOpener(_users_body(totalResults=9, startIndex=1, Resources=[]))
    with pytest.raises(OciApiError) as ei:
        list(make_client(creds, opener).iter_users())
    assert ei.value.retryable


def test_iter_users_missing_total_raises_before_yielding(creds):
    opener = FakeOpener(_users_body(startIndex=1, Resources=[{"id": "u1"}]))
    got = []
    with pytest.raises(OciApiError) as ei:
        for user in make_client(creds, opener).iter_users():
            got.append(user)
    assert ei.value.retryable and got == []


def test_iter_users_boolean_total_raises(creds):
    opener = FakeOpener(_users_body(totalResults=True, startIndex=1, Resources=[{"id": "u1"}]))
    with pytest.raises(OciApiError) as ei:
        list(make_client(creds, opener).iter_users())
    assert ei.value.retryable


def test_iter_users_total_shrinks_mid_walk_raises(creds):
    first = _users_body(totalResults=101, startIndex=1, Resources=[{"id": f"u{i}"} for i in range(100)])
    second = _users_body(totalResults=100, startIndex=101, Resources=[])
    with pytest.raises(OciApiError) as ei:
        list(make_client(creds, FakeOpener(first, second)).iter_users())
    assert ei.value.retryable


def test_iter_users_total_grows_mid_walk_raises(creds):
    first = _users_body(totalResults=2, startIndex=1, Resources=[{"id": "u1"}])
    second = _users_body(totalResults=3, startIndex=2, Resources=[{"id": "u2"}])
    with pytest.raises(OciApiError) as ei:
        list(make_client(creds, FakeOpener(first, second)).iter_users())
    assert ei.value.retryable


def test_iter_users_more_users_than_total_raises(creds):
    page = _users_body(totalResults=1, startIndex=1, Resources=[{"id": "u1"}, {"id": "u2"}])
    with pytest.raises(OciApiError) as ei:
        list(make_client(creds, FakeOpener(page)).iter_users())
    assert ei.value.retryable


def test_iter_users_page_cap_raises(creds, monkeypatch):
    from src.lanes.oci import client as client_mod

    monkeypatch.setattr(client_mod, "MAX_PAGES", 2)
    pages = [_users_body(totalResults=10, startIndex=i + 1, Resources=[{"id": f"u{i}"}]) for i in range(2)]
    with pytest.raises(OciApiError) as ei:
        list(make_client(creds, FakeOpener(*pages)).iter_users())
    assert ei.value.retryable and "page cap" in str(ei.value)


def test_iter_users_zero_total_yields_nothing(creds):
    opener = FakeOpener(_users_body(totalResults=0, Resources=[]))
    assert list(make_client(creds, opener).iter_users()) == []


def test_iter_users_deadline_mid_walk_raises_not_short_list(creds):
    from src.lanes.oci.client import DeadlinePassed

    now = [0.0]
    first = _users_body(totalResults=3, startIndex=1, Resources=[{"id": "u1"}])

    class Opener(FakeOpener):
        def open(self, req, timeout=None):
            out = super().open(req, timeout)
            now[0] = 2000.0  # past the deadline after page 1
            return out

    c = make_client(creds, Opener(first), clock=lambda: now[0])
    with pytest.raises(DeadlinePassed):
        list(c.iter_users())


def test_get_user(creds):
    opener = FakeOpener(FakeResp(200, fixture("user.json")))
    assert make_client(creds, opener).get_user("user-id-1")["id"] == "user-id-1"
    assert opener.requests[0].full_url == DOMAIN + "/admin/v1/Users/user-id-1"


def _members_page(total, start, ids, per_page=None, **extra):
    body = {
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": total,
        "itemsPerPage": per_page if per_page is not None else len(ids),
        "startIndex": start,
        "Resources": [{"id": i, "userName": f"{i}@example.invalid"} for i in ids],
    }
    body.update(extra)
    return FakeResp(200, json.dumps(body).encode())


def test_list_members_walks_users_filter_pages(creds):
    ids = [f"u{n}" for n in range(54)]
    opener = FakeOpener(
        _members_page(54, 1, ids[:20]), _members_page(54, 21, ids[20:40]), _members_page(54, 41, ids[40:])
    )
    assert make_client(creds, opener).list_members("group-id-1") == ids
    urls = [r.full_url for r in opener.requests]
    assert len(urls) == 3
    prefix = DOMAIN + "/admin/v1/Users?filter=groups.value%20eq%20%22group-id-1%22&count=100&startIndex="
    assert [u.removeprefix(prefix) for u in urls] == ["1", "21", "41"]
    assert all(r.get_method() == "GET" for r in opener.requests)


def test_list_members_fixture_pages(creds):
    opener = FakeOpener(FakeResp(200, fixture("users_page1.json")), FakeResp(200, fixture("users_page2.json")))
    assert make_client(creds, opener).list_members("group-id-1") == ["user-id-1", "user-id-2", "user-id-3"]


def test_list_members_advances_by_resources_returned_when_server_clamps_count(creds):
    opener = FakeOpener(_members_page(5, 1, ["a", "b"]), _members_page(5, 3, ["c", "d"]), _members_page(5, 5, ["e"]))
    assert make_client(creds, opener).list_members("g") == ["a", "b", "c", "d", "e"]
    assert [r.full_url.rsplit("startIndex=", 1)[1] for r in opener.requests] == ["1", "3", "5"]


def test_list_members_empty_group(creds):
    opener = FakeOpener(_members_page(0, 1, []))
    assert make_client(creds, opener).list_members("g") == []
    assert len(opener.requests) == 1


def test_list_members_empty_page_before_total_is_retryable(creds):
    opener = FakeOpener(_members_page(5, 1, ["a", "b"], per_page=2), _members_page(5, 3, [], per_page=2))
    with pytest.raises(OciApiError) as exc:
        make_client(creds, opener).list_members("g")
    assert exc.value.retryable is True


def test_list_members_total_changing_mid_walk_is_retryable(creds):
    opener = FakeOpener(_members_page(4, 1, ["a", "b"]), _members_page(5, 3, ["c", "d"]))
    with pytest.raises(OciApiError) as exc:
        make_client(creds, opener).list_members("g")
    assert exc.value.retryable is True


def test_list_members_page_cap_stops_runaway(creds):
    # total 6 at 2 per page allows 5 pages; a server that keeps returning single rows hits the cap first.
    pages = [_members_page(6, n, [f"x{n}"], per_page=2) for n in range(1, 6)]
    opener = FakeOpener(*pages)
    with pytest.raises(OciApiError) as exc:
        make_client(creds, opener).list_members("g")
    assert exc.value.retryable is True
    assert len(opener.requests) == 5


def test_list_members_repeated_user_is_retryable(creds):
    opener = FakeOpener(_members_page(4, 1, ["a", "b"]), _members_page(4, 3, ["b", "c"]))
    with pytest.raises(OciApiError) as exc:
        make_client(creds, opener).list_members("g")
    assert exc.value.retryable is True


def test_list_members_zero_total_with_resources_is_retryable(creds):
    opener = FakeOpener(_members_page(0, 1, ["a"]))
    with pytest.raises(OciApiError) as exc:
        make_client(creds, opener).list_members("g")
    assert exc.value.retryable is True


def test_list_members_more_ids_than_total_is_retryable(creds):
    opener = FakeOpener(_members_page(3, 1, ["a", "b"]), _members_page(3, 3, ["c", "d"]))
    with pytest.raises(OciApiError) as exc:
        make_client(creds, opener).list_members("g")
    assert exc.value.retryable is True


def test_list_members_malformed_page_is_retryable(creds):
    opener = FakeOpener(FakeResp(200, json.dumps({"totalResults": 1, "Resources": [{"userName": "x"}]}).encode()))
    with pytest.raises(OciApiError) as exc:
        make_client(creds, opener).list_members("g")
    assert exc.value.retryable is True


def test_list_members_deadline_between_pages_raises_before_next_send(creds):
    clock = {"t": 0.0}

    class AdvancingOpener(FakeOpener):
        def open(self, req, timeout=None):
            resp = super().open(req, timeout=timeout)
            clock["t"] = 100.0
            return resp

    opener = AdvancingOpener(_members_page(4, 1, ["a", "b"]), _members_page(4, 3, ["c", "d"]))
    client = OciScimClient(creds, deadline=50.0, opener=opener, sleep=lambda s: None, clock=lambda: clock["t"])
    with pytest.raises(DeadlinePassed):
        client.list_members("g")
    assert len(opener.requests) == 1


def test_list_members_rejects_malformed_group_id(creds):
    with pytest.raises(ValueError):
        make_client(creds, FakeOpener()).list_members('g" or 1 eq 1')


# --- writes --------------------------------------------------------------------------------------


def test_add_member_sends_patchop_body(creds):
    opener = FakeOpener(FakeResp(200))
    make_client(creds, opener).add_member("g1", "u1")
    req = opener.requests[0]
    assert req.get_method() == "PATCH"
    assert req.full_url == DOMAIN + "/admin/v1/Groups/g1"
    assert json.loads(req.data) == {
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [{"op": "add", "path": "members", "value": [{"value": "u1", "type": "User"}]}],
    }
    assert "authorization" in {k.lower() for k in req.headers}


def test_remove_member_uses_value_filter_path(creds):
    opener = FakeOpener(FakeResp(200))
    assert make_client(creds, opener).remove_member("g1", "u1") is True
    assert json.loads(opener.requests[0].data)["Operations"] == [{"op": "remove", "path": 'members[value eq "u1"]'}]


def test_remove_member_rejects_unsafe_user_id(creds):
    opener = FakeOpener()
    with pytest.raises(ValueError):
        make_client(creds, opener).remove_member("g1", 'x" or value pr or "y')
    assert opener.requests == []


def test_add_member_succeeds_on_200_group_resource_including_repeat_add(creds):
    opener = FakeOpener(FakeResp(200, fixture("group_patch_200.json")))
    assert make_client(creds, opener).add_member("g", "u") is None


def test_remove_member_true_on_200_even_for_a_non_member(creds):
    # Probe E(a): removing a real non-member is also a 200 with the group resource; Oracle does not distinguish.
    opener = FakeOpener(FakeResp(200, fixture("group_patch_200.json")))
    assert make_client(creds, opener).remove_member("g", "u") is True


def test_404_resource_does_not_exist_stays_an_error_on_remove_and_add(creds):
    # Probe E(b): a nonexistent user id is a 404. It can equally mean a wrong group id, so it is never success.
    for call in (lambda c: c.remove_member("g", "u"), lambda c: c.add_member("g", "u")):
        client = make_client(creds, FakeOpener((404, fixture("error_resource_does_not_exist.json"), None)))
        with pytest.raises(OciApiError) as ei:
            call(client)
        assert ei.value.status == 404 and ei.value.retryable is False and ei.value.scim_type is None


def test_probe_placeholders_are_gone():
    assert not any(hasattr(oci_client, n) for n in ("ProbeResponse", "REMOVE_NON_MEMBER", "ADD_EXISTING_MEMBER"))


# --- 429 / deadline / timeout --------------------------------------------------------------------


def test_429_retries_inside_deadline(creds):
    sleeps = []
    opener = FakeOpener((429, b"{}", {"Retry-After": "2"}), (429, b"{}", {"Retry-After": "1"}), FakeResp(200, b"{}"))
    c = make_client(creds, opener, sleep=sleeps.append)
    c.get_user("u")
    assert sleeps == [2.0, 1.0]
    assert len(opener.requests) == 3


def test_429_gives_up_after_max_attempts(creds):
    opener = FakeOpener(*[(429, b"{}", {"Retry-After": "0"})] * 5)
    with pytest.raises(OciApiError) as ei:
        make_client(creds, opener).get_user("u")
    assert ei.value.status == 429 and ei.value.retryable is True
    assert len(opener.requests) == MAX_429_ATTEMPTS


def test_deadline_checked_before_each_send(creds):
    opener = FakeOpener()
    c = make_client(creds, opener, deadline=10.0, clock=lambda: 10.0)
    with pytest.raises(DeadlinePassed):
        c.add_member("g", "u")
    assert opener.requests == []


def test_deadline_checked_before_each_429_retry(creds):
    sleeps = []
    opener = FakeOpener((429, b"{}", {"Retry-After": "7"}), FakeResp(200))
    c = make_client(creds, opener, deadline=5.0, clock=lambda: 0.0, sleep=sleeps.append)
    with pytest.raises(DeadlinePassed):
        c.get_user("u")
    assert len(opener.requests) == 1
    assert sleeps == []


def test_socket_timeout_is_min_of_4s_and_remaining(creds):
    o1 = FakeOpener(FakeResp(200))
    make_client(creds, o1, deadline=100.0, clock=lambda: 0.0).get_user("u")
    assert o1.timeouts == [SOCKET_TIMEOUT_SECONDS] == [4.0]
    o2 = FakeOpener(FakeResp(200))
    make_client(creds, o2, deadline=101.5, clock=lambda: 100.0).get_user("u")
    assert o2.timeouts == [1.5]


# --- transport / body-read failures are always typed ---------------------------------------------


class _BrokenBody:
    def __init__(self, exc):
        self.exc = exc

    def read(self, n=-1):
        raise self.exc

    def close(self):
        pass


def _http_error_with_broken_body(status, headers=None):
    return urllib.error.HTTPError("https://x.invalid/", status, "err", headers or {}, _BrokenBody(TimeoutError("slow")))


def test_incomplete_read_is_retryable_oci_error(creds):
    import http.client

    c = make_client(creds, FakeOpener(http.client.IncompleteRead(b"par")))
    with pytest.raises(OciApiError) as ei:
        c.get_user("u")
    assert ei.value.retryable is True and ei.value.status is None


def test_bad_status_line_is_retryable_oci_error(creds):
    import http.client

    c = make_client(creds, FakeOpener(http.client.BadStatusLine("")))
    with pytest.raises(OciApiError) as ei:
        c.get_user("u")
    assert ei.value.retryable is True


def test_503_with_unreadable_body_keeps_status(creds):
    c = make_client(creds, FakeOpener(_http_error_with_broken_body(503)))
    with pytest.raises(OciApiError) as ei:
        c.get_user("u")
    assert ei.value.status == 503 and ei.value.retryable is True


def test_429_with_unreadable_body_still_retries(creds):
    sleeps = []
    opener = FakeOpener(_http_error_with_broken_body(429, {"Retry-After": "2"}), FakeResp(200, b"{}"))
    make_client(creds, opener, sleep=sleeps.append).get_user("u")
    assert sleeps == [2.0] and len(opener.requests) == 2


def test_429_with_unreadable_body_respects_deadline(creds):
    opener = FakeOpener(_http_error_with_broken_body(429, {"Retry-After": "7"}))
    with pytest.raises(DeadlinePassed):
        make_client(creds, opener, deadline=5.0).get_user("u")
