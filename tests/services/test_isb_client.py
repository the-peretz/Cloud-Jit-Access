"""The signed Innovation Sandbox on AWS (ISB) API client.

Field names, enum values and the one error message the pool-empty matcher keys
on are copied from ISB v1.3.6's own Smithy model and source
(source/api-model/src/main/smithy/{leases,common}.smithy,
source/common/data/encoding.ts, source/lambdas/api/leases/src/smithy/lease-operations.ts).
Nothing here is guessed. The assumptions Phase 0 must still confirm against a live ISB are
isolated in named constants in src/services/isb_client.py and listed in the Task 3 report.
"""

import io
import json
import urllib.error
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from unittest.mock import MagicMock

import pytest

from src.services import isb_client
from src.services.isb_client import IsbClient, IsbError

HOST = "abc123.execute-api.us-east-1.amazonaws.com"
BASE = f"https://{HOST}/prod/"
ROLE = "arn:aws:iam::111111111111:role/isb-m2m"
EXTERNAL_ID = "ext-secret-value"
UUID = "12345678-90ab-4cde-8f12-34567890abcd"
TEMPLATE = "aaaaaaaa-90ab-4cde-8f12-34567890abcd"

# Computed with node (Buffer.from(JSON.stringify({userEmail, uuid})).toString("base64url")), which is
# exactly what ISB's encoding.ts does. Key order userEmail, uuid; compact JSON; no padding.
LEASE_ID_ASCII = (
    "eyJ1c2VyRW1haWwiOiJ1c2VyQGV4YW1wbGUuY29tIiwidXVpZCI6IjEyMzQ1Njc4LTkwYWItNGNkZS04ZjEyLTM0NTY3ODkwYWJjZCJ9"
)
LEASE_ID_UNICODE = "eyJ1c2VyRW1haWwiOiJKw7ZyZy5PJ05laWwreEBFeGFtcGxlLmNvbSIsInV1aWQiOiIxMjM0NTY3OC05MGFiLTRjZGUtOGYxMi0zNDU2Nzg5MGFiY2QifQ"

# The twelve values of `enum LeaseStatus` in leases.smithy at v1.3.6.
SMITHY_LEASE_STATUSES = {
    "PendingApproval",
    "ApprovalDenied",
    "Active",
    "Frozen",
    "Provisioning",
    "Expired",
    "BudgetExceeded",
    "ManuallyTerminated",
    "UserTerminated",
    "AccountQuarantined",
    "Ejected",
    "ProvisioningFailed",
}


class FakeResponse:
    def __init__(self, status, body):
        self.status = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self, amount=-1):
        return self._body if amount < 0 else self._body[:amount]

    def close(self):
        pass


class FakeOpener:
    """Queue of canned outcomes: a FakeResponse, or an exception instance to raise."""

    def __init__(self, *outcomes):
        self.outcomes = list(outcomes)
        self.requests = []
        self.timeouts = []

    def __call__(self, request, timeout):
        self.requests.append(request)
        self.timeouts.append(timeout)
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def http_error(code, body=b"{}"):
    return urllib.error.HTTPError(
        BASE, code, "x", {}, io.BytesIO(body if isinstance(body, bytes) else json.dumps(body).encode())
    )


def sts_client():
    sts = MagicMock()
    sts.assume_role.return_value = {
        "Credentials": {
            "AccessKeyId": "ASIAEXAMPLEKEYID0000",
            "SecretAccessKey": "secret-access-key-value",
            "SessionToken": "session-token-value",
        }
    }
    return sts


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def make_client(*outcomes, sts=None, clock=None, base_url=BASE):
    opener = FakeOpener(*outcomes)
    client = IsbClient(
        base_url=base_url,
        role_arn=ROLE,
        external_id=EXTERNAL_ID,
        opener=opener,
        sts_client=sts or sts_client(),
        clock=clock or Clock(),
    )
    return client, opener


def wire_lease(status="Active", **overrides):
    lease = {
        "userEmail": "User@Example.com",
        "uuid": UUID,
        "status": status,
        "originalLeaseTemplateUuid": TEMPLATE,
        "originalLeaseTemplateName": "Example Template",
        "comments": "cab-lease:L-1",
        "leaseId": LEASE_ID_ASCII,
        "awsAccountId": "123456789012",
        "expirationDate": "2026-11-01T08:30:00Z",
        "totalCostAccrued": 12.5,
    }
    lease.update(overrides)
    return lease


def success(data, status=200):
    return FakeResponse(status, {"status": "success", "data": data})


# --- construction and transport -----------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        f"http://{HOST}/prod/",  # not https
        f"https://{HOST}@evil.example.com/prod/",  # userinfo: the real host is evil.example.com
        "https://evil.example.com/prod/",  # not an execute-api host: no region to sign for
        f"https://{HOST}:8443/prod/",  # a port is not part of the configured host
        f"https://{HOST}/prod/?x=1",  # query
        f"https://{HOST}/prod/#frag",  # fragment
        f"https://{HOST}.evil.com/prod/",  # suffix host: an unanchored regex would accept it and sign for it
        f"https://{HOST}-evil.com/prod/",  # suffix host, hyphen variant
        f"https://{HOST}@evil.com/prod/",  # userinfo with the good host as the "user"
        f"https://{HOST}.evil.com@{HOST}/prod/",  # good host after userinfo is still a userinfo URL
        "",
    ],
)
def test_a_foreign_or_malformed_base_url_is_refused_at_construction(bad_url):
    with pytest.raises(IsbError) as err:
        IsbClient(base_url=bad_url, role_arn=ROLE, external_id=EXTERNAL_ID)
    assert err.value.code == "unavailable"


def test_the_request_goes_to_the_configured_host_exactly_over_https_with_a_ten_second_timeout():
    client, opener = make_client(success({"result": []}))

    client.list_leases()

    (request,) = opener.requests
    assert request.full_url.startswith(f"https://{HOST}/prod/leases")
    assert opener.timeouts == [10]


def test_the_default_opener_never_follows_a_redirect():
    handlers = IsbClient.default_opener_handlers()

    assert any(isinstance(h, isb_client._NoRedirectHandler) for h in handlers)
    assert not any(type(h).__name__ == "HTTPRedirectHandler" for h in handlers)
    assert (
        isb_client._NoRedirectHandler().redirect_request(None, None, 302, "Found", {}, "https://evil.example.com/")
        is None
    )


def test_a_302_through_the_real_default_opener_is_not_followed_and_the_signed_headers_are_not_resent(monkeypatch):
    """The client built WITHOUT an injected opener, so `__init__` installs the production one. The only fake is
    the socket layer: HTTPSHandler.https_open answers 302 to a foreign host and records every request it sees."""
    import urllib.request
    import urllib.response
    from email.message import Message

    seen = []

    def fake_https_open(self, request):
        seen.append(request)
        headers = Message()
        headers["Location"] = "https://evil.example.com/steal"
        response = urllib.response.addinfourl(io.BytesIO(b""), headers, request.full_url, code=302)
        response.msg = "Found"
        return response

    monkeypatch.setattr(urllib.request.HTTPSHandler, "https_open", fake_https_open)
    client = IsbClient(base_url=BASE, role_arn=ROLE, external_id=EXTERNAL_ID, sts_client=sts_client())

    with pytest.raises(IsbError) as err:
        client.get_lease(LEASE_ID_ASCII)

    assert err.value.code == "unavailable"
    assert err.value.http_status == 302
    assert [r.full_url for r in seen] == [f"https://{HOST}/prod/leases/{LEASE_ID_ASCII}"]
    assert any(k.lower() == "authorization" for k, _ in seen[0].header_items())


def test_a_redirect_response_is_an_ambiguous_outcome_never_followed():
    client, _ = make_client(http_error(302))

    with pytest.raises(IsbError) as err:
        client.get_lease(LEASE_ID_ASCII)

    assert err.value.code == "unavailable"


def test_requests_are_sigv4_signed_for_execute_api_in_the_hosts_region():
    client, opener = make_client(success({"result": []}))

    client.list_leases()

    headers = {k.lower(): v for k, v in opener.requests[0].header_items()}
    auth = headers["authorization"]
    assert auth.startswith("AWS4-HMAC-SHA256 Credential=ASIAEXAMPLEKEYID0000/")
    scope = auth.split("Credential=")[1].split(",")[0]
    _key, _date, region, service, terminator = scope.split("/")
    assert (region, service, terminator) == ("us-east-1", "execute-api", "aws4_request")
    assert "host" in auth.split("SignedHeaders=")[1].split(",")[0].split(";")
    assert headers["x-amz-security-token"] == "session-token-value"
    assert headers["x-amz-date"]


def test_the_region_is_parsed_from_the_host_not_assumed():
    client, opener = make_client(
        success({"result": []}), base_url="https://zzz.execute-api.eu-west-2.amazonaws.com/prod/"
    )

    client.list_leases()

    auth = {k.lower(): v for k, v in opener.requests[0].header_items()}["authorization"]
    assert "/eu-west-2/execute-api/aws4_request" in auth


def test_a_post_carries_a_json_content_type_and_the_signature_covers_it():
    client, opener = make_client(success(wire_lease("PendingApproval", leaseId=None), status=201))

    client.request_lease(user_email="user@example.com", template_id=TEMPLATE, correlation="cab-lease:L-1")

    request = opener.requests[0]
    headers = {k.lower(): v for k, v in request.header_items()}
    assert headers["content-type"] == "application/json"
    assert request.get_method() == "POST"
    assert "content-type" in headers["authorization"].split("SignedHeaders=")[1].split(",")[0].split(";")


def test_assume_role_passes_the_external_id_and_fifteen_minute_duration():
    sts = sts_client()
    client, _ = make_client(success({"result": []}), sts=sts)

    client.list_leases()

    kwargs = sts.assume_role.call_args.kwargs
    assert kwargs["RoleArn"] == ROLE
    assert kwargs["ExternalId"] == EXTERNAL_ID
    assert kwargs["DurationSeconds"] == 900
    assert kwargs["RoleSessionName"]


def test_credentials_are_cached_until_two_minutes_before_expiry_then_refreshed():
    sts = sts_client()
    clock = Clock()
    client, _ = make_client(*[success({"result": []}) for _ in range(4)], sts=sts, clock=clock)

    client.list_leases()
    clock.now += 779  # 900 - 120 = 780 s of validity
    client.list_leases()
    assert sts.assume_role.call_count == 1

    clock.now += 2  # now 781 s after the first assume
    client.list_leases()
    assert sts.assume_role.call_count == 2


def test_an_sts_failure_is_not_sent_not_unavailable_and_leaks_nothing():
    """Gap review A G-2. ``unavailable`` means "sent, outcome unknown". A request that never left the process is a
    different thing, and ``provision`` must be able to tell them apart: only the second may not be retried."""
    sts = MagicMock()
    sts.assume_role.side_effect = RuntimeError(f"denied for {ROLE} with {EXTERNAL_ID}")
    client, opener = make_client(sts=sts)

    with pytest.raises(IsbError) as err:
        client.list_leases()

    assert err.value.code == "not_sent"
    assert EXTERNAL_ID not in str(err.value) and ROLE not in str(err.value)
    assert opener.requests == []


def test_ensure_credentials_assumes_the_role_once_and_the_call_reuses_them():
    sts = sts_client()
    client, _ = make_client(success({"result": []}), sts=sts)

    client.ensure_credentials()
    client.list_leases()

    assert sts.assume_role.call_count == 1


def test_ensure_credentials_raises_not_sent_when_sts_fails():
    sts = MagicMock()
    sts.assume_role.side_effect = RuntimeError("throttled")
    client, opener = make_client(sts=sts)

    with pytest.raises(IsbError) as err:
        client.ensure_credentials()

    assert err.value.code == "not_sent"
    assert opener.requests == []


def test_repr_hides_the_credentials_and_external_id():
    client, _ = make_client(success({"result": []}))
    client.list_leases()

    text = repr(client) + str(client)

    for secret in (EXTERNAL_ID, "secret-access-key-value", "session-token-value", "ASIAEXAMPLEKEYID0000"):
        assert secret not in text


def test_nothing_secret_or_from_the_body_is_logged(caplog):
    caplog.set_level("DEBUG", logger="src.services.isb_client")
    body = {"status": "fail", "data": {"errors": [{"message": "BODY-MARKER alice@example.com"}]}}
    client, _ = make_client(http_error(400, body), http_error(503), urllib.error.URLError("conn refused"))

    for call in (
        lambda: client.get_lease(LEASE_ID_ASCII),
        lambda: client.get_lease(LEASE_ID_ASCII),
        lambda: client.list_leases(user_email="alice@example.com"),
    ):
        with pytest.raises(IsbError):
            call()

    logged = "\n".join(r.getMessage() for r in caplog.records if r.name == "src.services.isb_client")
    assert logged, "the failures should have been logged"
    for forbidden in (
        EXTERNAL_ID,
        "secret-access-key-value",
        "session-token-value",
        "BODY-MARKER",
        "alice@example.com",
        HOST,
    ):
        assert forbidden not in logged


# --- error classes ----------------------------------------------------------------------------


def _request_lease(client):
    return client.request_lease(user_email="user@example.com", template_id=TEMPLATE, correlation="cab-lease:L-1")


def test_pool_empty_is_the_409_no_accounts_available_message():
    # lease-operations.ts: NoAccountsAvailableError -> 409 "No accounts are available to lease."
    body = {"status": "fail", "data": {"errors": [{"message": "No accounts are available to lease."}]}}
    client, _ = make_client(http_error(409, body))

    with pytest.raises(IsbError) as err:
        _request_lease(client)

    assert err.value.code == "pool_empty"


def test_the_other_409_is_a_plain_rejection_not_pool_empty():
    # MaxNumberOfLeasesExceededError -> 409 with a different message
    body = {
        "status": "fail",
        "data": {"errors": [{"message": "You have reached the maximum number of active/pending leases allowed (1)."}]},
    }
    client, _ = make_client(http_error(409, body))

    with pytest.raises(IsbError) as err:
        _request_lease(client)

    assert err.value.code == "rejected"


def test_pool_empty_matching_is_a_named_single_point():
    assert isb_client.is_pool_empty_response(409, ["No accounts are available to lease."]) is True
    assert isb_client.is_pool_empty_response(409, ["nope"]) is False
    assert isb_client.is_pool_empty_response(400, ["No accounts are available to lease."]) is False
    assert isb_client.is_pool_empty_response(409, []) is False


@pytest.mark.parametrize(
    ("status", "code"),
    [
        (400, "rejected"),
        (401, "rejected"),
        (403, "rejected"),
        (409, "rejected"),
        (415, "rejected"),
        (422, "rejected"),
        (404, "not_found"),
        (408, "unavailable"),
        (429, "unavailable"),  # not accepted, but retryable: recovered through list_leases, never a failed lease
        (500, "unavailable"),
        (502, "unavailable"),
        (503, "unavailable"),
        (504, "unavailable"),
        (302, "unavailable"),
    ],
)
def test_http_status_maps_to_an_error_class(status, code):
    client, _ = make_client(http_error(status))

    with pytest.raises(IsbError) as err:
        client.get_lease(LEASE_ID_ASCII)

    assert err.value.code == code
    assert err.value.http_status == status


@pytest.mark.parametrize(
    "failure",
    [
        TimeoutError("timed out"),
        urllib.error.URLError("connection refused"),
        ConnectionResetError("reset"),
        OSError("ssl handshake"),
    ],
)
def test_timeouts_and_connection_errors_are_ambiguous(failure):
    client, _ = make_client(failure)

    with pytest.raises(IsbError) as err:
        _request_lease(client)

    assert err.value.code == "unavailable"


@pytest.mark.parametrize(
    "response",
    [
        FakeResponse(201, b"<html>gateway</html>"),
        FakeResponse(201, b"[]"),
        FakeResponse(201, {"status": "success"}),  # no data: the lease may exist
        FakeResponse(201, {"status": "error", "data": wire_lease("PendingApproval")}),
        FakeResponse(201, {"data": wire_lease("PendingApproval")}),
        FakeResponse(201, {"status": "success", "data": {"uuid": UUID}}),  # no userEmail/status
    ],
)
def test_a_2xx_without_a_well_formed_jsend_lease_is_ambiguous_not_a_failure(response):
    client, _ = make_client(response)

    with pytest.raises(IsbError) as err:
        _request_lease(client)

    assert err.value.code == "unavailable"


# --- request_lease -----------------------------------------------------------------------------


def test_request_lease_posts_template_user_and_the_correlation_tag_in_comments():
    client, opener = make_client(success(wire_lease("PendingApproval", leaseId=None), status=201))

    _request_lease(client)

    request = opener.requests[0]
    assert request.get_method() == "POST"
    assert request.full_url == f"https://{HOST}/prod/leases"
    assert json.loads(request.data) == {
        "leaseTemplateUuid": TEMPLATE,
        "userEmail": "user@example.com",
        "comments": "cab-lease:L-1",
    }


def test_request_lease_derives_the_lease_id_from_uuid_and_the_responses_own_email_casing():
    # RequestLease returns `uuid` and NO leaseId (leases.smithy). ISB's leaseId is
    # base64url(JSON.stringify({userEmail, uuid})) -- encoding.ts + lease-operations.ts.
    client, _ = make_client(
        success(wire_lease("PendingApproval", leaseId=None, userEmail="user@example.com"), status=201)
    )

    lease = _request_lease(client)

    assert lease["isb_lease_id"] == LEASE_ID_ASCII
    assert lease["status_class"] == "pending"
    assert lease["correlation"] == "cab-lease:L-1"


def test_lease_id_derivation_matches_node_for_ascii_and_non_ascii_emails():
    assert isb_client.derive_lease_id("user@example.com", UUID) == LEASE_ID_ASCII
    assert isb_client.derive_lease_id("Jörg.O'Neil+x@Example.com", UUID) == LEASE_ID_UNICODE


def test_lease_id_derivation_uses_the_raw_email_never_the_casefolded_one():
    assert isb_client.derive_lease_id("User@Example.com", UUID) != isb_client.derive_lease_id("user@example.com", UUID)
    client, _ = make_client(
        success(wire_lease("PendingApproval", leaseId=None, userEmail="User@Example.com"), status=201)
    )

    lease = _request_lease(client)

    assert lease["isb_lease_id"] == isb_client.derive_lease_id("User@Example.com", UUID)
    assert lease["user_email"] == "user@example.com"  # the bot-facing value is casefolded


def test_a_returned_lease_id_wins_over_derivation():
    client, _ = make_client(success(wire_lease("Active", leaseId="OPAQUE_ID-from_isb")))

    assert client.get_lease("OPAQUE_ID-from_isb")["isb_lease_id"] == "OPAQUE_ID-from_isb"


def test_a_read_response_with_no_lease_id_is_ambiguous_not_derived():
    client, _ = make_client(success(wire_lease("Active", leaseId=None)))

    with pytest.raises(IsbError) as err:
        client.get_lease(LEASE_ID_ASCII)

    assert err.value.code == "unavailable"


@pytest.mark.parametrize("bad", ["", "L-1", "cab-lease:", "cab-lease:a b", "cab-lease:" + "x" * 200, "other:L-1"])
def test_a_correlation_that_is_not_a_cab_lease_tag_is_refused_before_any_request(bad):
    client, opener = make_client()

    with pytest.raises(IsbError) as err:
        client.request_lease(user_email="user@example.com", template_id=TEMPLATE, correlation=bad)

    assert err.value.code == "rejected"
    assert opener.requests == []


def test_request_lease_is_never_retried():
    client, opener = make_client(http_error(503), success(wire_lease("PendingApproval", leaseId=None), status=201))

    with pytest.raises(IsbError):
        _request_lease(client)

    assert len(opener.requests) == 1


# --- get_lease, status mapping ----------------------------------------------------------------


def test_status_class_keys_are_exactly_the_smithy_enum():
    assert set(isb_client.STATUS_CLASS) == SMITHY_LEASE_STATUSES
    assert set(isb_client.STATUS_CLASS.values()) <= {"pending", "active", "frozen", "ended"}
    assert set(isb_client.STATUS_END_REASON) == {s for s, c in isb_client.STATUS_CLASS.items() if c == "ended"}
    assert set(isb_client.STATUS_END_REASON.values()) <= {
        "expired",
        "terminated",
        "budget_exceeded",
        "provisioning_failed",
        "pool_empty",
        "admin",
    }


@pytest.mark.parametrize("status", sorted(SMITHY_LEASE_STATUSES))
def test_get_lease_maps_every_pinned_status(status):
    client, _ = make_client(success(wire_lease(status)))

    lease = client.get_lease(LEASE_ID_ASCII)

    assert lease["isb_status"] == status
    assert lease["status_class"] == isb_client.STATUS_CLASS[status]
    assert lease["end_reason"] == isb_client.STATUS_END_REASON.get(status)


def test_the_status_mapping_is_pinned_value_for_value():
    assert isb_client.STATUS_CLASS == {
        "PendingApproval": "pending",
        "Provisioning": "pending",
        "Active": "active",
        "Frozen": "frozen",
        "ApprovalDenied": "ended",
        "Expired": "ended",
        "BudgetExceeded": "ended",
        "ManuallyTerminated": "ended",
        "UserTerminated": "ended",
        "AccountQuarantined": "ended",
        "Ejected": "ended",
        "ProvisioningFailed": "ended",
    }
    assert isb_client.STATUS_END_REASON == {
        "Expired": "expired",
        "BudgetExceeded": "budget_exceeded",
        "UserTerminated": "terminated",
        "ManuallyTerminated": "admin",
        "ApprovalDenied": "admin",
        "AccountQuarantined": "admin",
        "Ejected": "admin",
        "ProvisioningFailed": "provisioning_failed",
    }


def test_an_unmapped_status_raises_unknown_status():
    client, _ = make_client(success(wire_lease("Hibernating")))

    with pytest.raises(IsbError) as err:
        client.get_lease(LEASE_ID_ASCII)

    assert err.value.code == "unknown_status"


def test_get_lease_fields_are_normalised():
    client, opener = make_client(success(wire_lease("Active")))

    lease = client.get_lease(LEASE_ID_ASCII)

    assert opener.requests[0].full_url == f"https://{HOST}/prod/leases/{LEASE_ID_ASCII}"
    assert opener.requests[0].get_method() == "GET"
    assert lease == {
        "isb_lease_id": LEASE_ID_ASCII,
        "user_email": "user@example.com",
        "status_class": "active",
        "isb_status": "Active",
        "end_reason": None,
        "account_id": "123456789012",
        "expires_at": "2026-11-01T08:30:00Z",
        "total_cost_usd": Decimal("12.5"),
        "correlation": "cab-lease:L-1",
    }


def test_optional_fields_absent_are_none_and_an_integer_cost_is_a_decimal():
    wire = wire_lease("PendingApproval", comments=None, awsAccountId=None, expirationDate=None, totalCostAccrued=None)
    for key in ("comments", "awsAccountId", "expirationDate", "totalCostAccrued"):
        wire.pop(key)
    client, _ = make_client(success(wire), success(wire_lease("Active", totalCostAccrued=7)))

    pending = client.get_lease(LEASE_ID_ASCII)
    spent = client.get_lease(LEASE_ID_ASCII)

    assert (pending["account_id"], pending["expires_at"], pending["total_cost_usd"], pending["correlation"]) == (
        None,
        None,
        None,
        None,
    )
    assert spent["total_cost_usd"] == Decimal("7")


def test_a_float_cost_keeps_its_decimal_digits():
    body = b'{"status":"success","data":' + json.dumps(wire_lease("Active")).encode() + b"}"
    body = body.replace(b'"totalCostAccrued": 12.5', b'"totalCostAccrued": 0.1')
    client, _ = make_client(FakeResponse(200, body))

    assert client.get_lease(LEASE_ID_ASCII)["total_cost_usd"] == Decimal("0.1")


@pytest.mark.parametrize(
    ("comments", "correlation"),
    [
        ("cab-lease:abc-123", "cab-lease:abc-123"),
        ("cab-lease:", None),
        ("hello", None),
        (None, None),
        ("  cab-lease:abc  ", "cab-lease:abc"),
        ("x cab-lease:abc", None),
        ("cab-lease:a b", None),
    ],
)
def test_the_correlation_is_parsed_only_from_a_whole_comment(comments, correlation):
    assert isb_client.parse_correlation(comments) == correlation


def test_a_malformed_lease_id_is_refused_before_any_request():
    client, opener = make_client()

    for bad in ("", "a/b", "../x", "a b", "a?b=c", "id@evil.example.com", "é"):
        with pytest.raises(IsbError) as err:
            client.get_lease(bad)
        assert err.value.code == "rejected"
    assert opener.requests == []


# --- list_leases ---------------------------------------------------------------------------------


def test_list_leases_sends_the_user_email_filter_and_follows_next_page_identifier():
    page1 = success({"result": [wire_lease("Active", uuid="u1", leaseId="ID1")], "nextPageIdentifier": "tok+/=1"})
    page2 = success({"result": [wire_lease("Frozen", uuid="u2", leaseId="ID2")], "nextPageIdentifier": "tok2"})
    page3 = success({"result": [wire_lease("Expired", uuid="u3", leaseId="ID3")]})
    client, opener = make_client(page1, page2, page3)

    leases = client.list_leases(user_email="user@example.com")

    assert [lease["isb_lease_id"] for lease in leases] == ["ID1", "ID2", "ID3"]
    first, second, third = (r.full_url for r in opener.requests)
    assert "userEmail=user%40example.com" in first and "pageIdentifier" not in first
    assert "userEmail=user%40example.com" in second and "pageIdentifier=tok%2B%2F%3D1" in second
    assert "pageIdentifier=tok2" in third


def test_list_leases_without_a_filter_sends_no_user_email():
    client, opener = make_client(success({"result": []}))

    assert client.list_leases() == []
    assert "userEmail" not in opener.requests[0].full_url


def test_list_leases_drops_rows_for_other_users_in_case_the_filter_is_ignored():
    rows = [
        wire_lease("Active", uuid="u1", leaseId="ID1", userEmail="USER@example.com"),
        wire_lease("Active", uuid="u2", leaseId="ID2", userEmail="other@example.com"),
    ]
    client, _ = make_client(success({"result": rows}))

    leases = client.list_leases(user_email="user@example.com")

    assert [lease["isb_lease_id"] for lease in leases] == ["ID1"]


def test_a_repeating_page_token_is_an_error_not_an_infinite_loop():
    page = success({"result": [], "nextPageIdentifier": "same"})
    client, _ = make_client(page, success({"result": [], "nextPageIdentifier": "same"}), success({"result": []}))

    with pytest.raises(IsbError) as err:
        client.list_leases()

    assert err.value.code == "unavailable"


def test_one_unmapped_status_in_a_list_raises_rather_than_hiding_a_lease():
    client, _ = make_client(
        success({"result": [wire_lease("Active", leaseId="ID1"), wire_lease("Weird", leaseId="ID2")]})
    )

    with pytest.raises(IsbError) as err:
        client.list_leases()

    assert err.value.code == "unknown_status"


def test_find_by_correlation_requires_the_same_user_and_the_exact_tag():
    rows = [
        wire_lease("Active", uuid="u1", leaseId="ID1", comments="cab-lease:L-1"),
        wire_lease("Active", uuid="u2", leaseId="ID2", comments="cab-lease:L-2"),
        wire_lease("Active", uuid="u3", leaseId="ID3", comments="cab-lease:L-1", userEmail="mallory@example.com"),
        wire_lease("Active", uuid="u4", leaseId="ID4", comments=None),
    ]
    client, _ = make_client(success({"result": rows}))

    found = client.find_by_correlation(user_email="user@example.com", correlation="cab-lease:L-1")

    assert [lease["isb_lease_id"] for lease in found] == ["ID1"]


def test_find_by_correlation_does_not_depend_on_isbs_exact_case_user_email_filter():
    """ISB stores IDC's casing ("Alice@Example.com") and its userEmail filter is an exact DynamoDB key match, so a
    casefolded filter would find nothing and the caller would POST a duplicate lease. List unfiltered, match locally."""
    stored = wire_lease("Active", uuid="u1", leaseId="ID1", userEmail="Alice@Example.com", comments="cab-lease:L-1")
    page1 = success(
        {
            "result": [wire_lease("Active", uuid="u0", leaseId="ID0", userEmail="bob@example.com")],
            "nextPageIdentifier": "p2",
        }
    )
    page2 = success({"result": [stored]})
    client, opener = make_client(page1, page2)

    found = client.find_by_correlation(user_email="alice@example.com", correlation="cab-lease:L-1")

    assert [lease["isb_lease_id"] for lease in found] == ["ID1"]
    assert len(opener.requests) == 2
    assert all("userEmail" not in r.full_url for r in opener.requests)
    assert "pageIdentifier=p2" in opener.requests[1].full_url


def test_find_by_correlation_returns_every_duplicate():
    rows = [
        wire_lease("Active", uuid="u1", leaseId="ID1", comments="cab-lease:L-1"),
        wire_lease("Frozen", uuid="u2", leaseId="ID2", comments="cab-lease:L-1"),
    ]
    client, _ = make_client(success({"result": rows}))

    assert len(client.find_by_correlation(user_email="user@example.com", correlation="cab-lease:L-1")) == 2


def test_find_by_correlation_never_reports_a_false_empty_when_isb_dropped_rows():
    page = success({"result": [], "error": "1 invalid records found: \n  bad row"})
    client, _ = make_client(page)

    with pytest.raises(IsbError) as err:
        client.find_by_correlation(user_email="user@example.com", correlation="cab-lease:L-1")

    assert err.value.code == "unavailable"


# --- ISB's `error` diagnostic: rows it dropped for failing its own validation ------------------------


@pytest.mark.parametrize("error", ["1 invalid records found: \n  x", "anything non-empty"])
def test_a_list_page_with_a_non_empty_error_is_an_incomplete_result(error):
    # utils.ts parseResults: invalid stored rows are DROPPED from `result` and reported only in `error`.
    client, _ = make_client(success({"result": [wire_lease("Active", leaseId="ID1")], "error": error}))

    with pytest.raises(IsbError) as err:
        client.list_leases()

    assert err.value.code == "unavailable"


def test_a_non_empty_error_on_a_later_page_also_fails_the_listing():
    client, _ = make_client(
        success({"result": [], "nextPageIdentifier": "p2"}),
        success({"result": [], "error": "2 invalid records found: "}),
    )

    with pytest.raises(IsbError) as err:
        client.list_leases()

    assert err.value.code == "unavailable"


@pytest.mark.parametrize("error", [None, ""])
def test_an_absent_or_empty_error_is_a_complete_result(error):
    data = {"result": [wire_lease("Active", leaseId="ID1")]}
    if error is not None:
        data["error"] = error
    client, _ = make_client(success(data))

    assert [lease["isb_lease_id"] for lease in client.list_leases()] == ["ID1"]


# --- update_expiration ---------------------------------------------------------------------------


def test_update_expiration_patches_the_expiration_date():
    client, opener = make_client(success(wire_lease("Active", leaseId=None)))

    assert client.update_expiration(isb_lease_id=LEASE_ID_ASCII, expires_at="2026-11-10T00:00:00Z") is None

    request = opener.requests[0]
    assert request.get_method() == "PATCH"
    assert request.full_url == f"https://{HOST}/prod/leases/{LEASE_ID_ASCII}"
    assert json.loads(request.data) == {"expirationDate": "2026-11-10T00:00:00Z"}


@pytest.mark.parametrize(
    ("given", "sent"),
    [
        ("2026-11-10T00:00:00Z", "2026-11-10T00:00:00Z"),
        ("2026-11-10T00:00:00+00:00", "2026-11-10T00:00:00Z"),
        ("2026-11-10T02:00:00+02:00", "2026-11-10T00:00:00Z"),
        ("2026-11-10T00:00:00.987654Z", "2026-11-10T00:00:00Z"),
        ("2026-11-10T00:00:00.5+00:00", "2026-11-10T00:00:00Z"),
        (datetime(2026, 11, 10, 0, 0, 0, 123456, tzinfo=timezone.utc), "2026-11-10T00:00:00Z"),
        (datetime(2026, 11, 9, 19, 0, 0, tzinfo=timezone(timedelta(hours=-5))), "2026-11-10T00:00:00Z"),
    ],
)
def test_update_expiration_sends_utc_with_a_trailing_z_and_no_fraction(given, sent):
    # ISB re-parses expirationDate with zod z.iso.datetime(): a trailing Z only, never +00:00.
    client, opener = make_client(success(wire_lease("Active", leaseId=None)))

    client.update_expiration(isb_lease_id=LEASE_ID_ASCII, expires_at=given)

    assert json.loads(opener.requests[0].data) == {"expirationDate": sent}


@pytest.mark.parametrize(
    "bad", [datetime(2026, 11, 10, 0, 0, 0), "2026-11-10T00:00:00", "2026-11-10", "tomorrow", "", None]
)
def test_update_expiration_refuses_a_naive_or_unparsable_time_before_any_request(bad):
    client, opener = make_client()

    with pytest.raises(ValueError):
        client.update_expiration(isb_lease_id=LEASE_ID_ASCII, expires_at=bad)

    assert opener.requests == []


def test_a_patch_that_times_out_is_ambiguous():
    client, _ = make_client(TimeoutError("timed out"))

    with pytest.raises(IsbError) as err:
        client.update_expiration(isb_lease_id=LEASE_ID_ASCII, expires_at="2026-11-10T00:00:00Z")

    assert err.value.code == "unavailable"


def test_a_patch_the_lease_refuses_is_a_rejection():
    client, _ = make_client(http_error(400, {"status": "fail", "data": {"errors": [{"message": "not monitored"}]}}))

    with pytest.raises(IsbError) as err:
        client.update_expiration(isb_lease_id=LEASE_ID_ASCII, expires_at="2026-11-10T00:00:00Z")

    assert err.value.code == "rejected"


@pytest.mark.parametrize("status", [401, 403])
def test_a_patch_the_credential_is_refused_for_is_unauthorized_not_a_rejection_of_the_change(status):
    """Gap review A G-3. A 401/403 says the CALLER may not patch (an expired or unmapped machine identity, an
    authorizer hiccup); ISB never judged the new date, so it must not be read as a refusal of the extension."""
    client, _ = make_client(http_error(status, {"message": "Forbidden"}))

    with pytest.raises(IsbError) as err:
        client.update_expiration(isb_lease_id=LEASE_ID_ASCII, expires_at="2026-11-10T00:00:00Z")

    assert err.value.code == "unauthorized"
    assert err.value.http_status == status


@pytest.mark.parametrize("status", [400, 409, 422])
def test_a_genuine_patch_refusal_is_still_a_rejection(status):
    client, _ = make_client(http_error(status, {"status": "fail"}))

    with pytest.raises(IsbError) as err:
        client.update_expiration(isb_lease_id=LEASE_ID_ASCII, expires_at="2026-11-10T00:00:00Z")

    assert err.value.code == "rejected"


def test_a_403_on_a_read_or_a_post_keeps_its_classification():
    """Only the extension PATCH changes: a refused POST still fails the lease (a definite refusal), as ruled."""
    client, _ = make_client(http_error(403, {}), http_error(403, {}))

    with pytest.raises(IsbError) as listing:
        client.list_leases()
    with pytest.raises(IsbError) as posting:
        client.request_lease(user_email="a@example.com", template_id=TEMPLATE, correlation="cab-lease:L-1")

    assert (listing.value.code, posting.value.code) == ("rejected", "rejected")


def test_a_nan_or_infinity_in_a_lease_is_a_malformed_response():
    """Gap review A m5: json.loads accepts NaN/Infinity by default, and Decimal('NaN') then fails in boto3 far from here."""
    body = b'{"status": "success", "data": {"result": [], "x": NaN}}'
    client, _ = make_client()
    assert client._parse_json(body) is None
    assert client._parse_json(b'{"a": Infinity}') is None
    assert client._parse_json(b'{"a": -Infinity}') is None
    assert client._parse_json(b'{"a": 1.5}') == {"a": Decimal("1.5")}


def test_a_404_on_the_post_is_a_definite_non_creation_so_a_rejection():
    """Gap review A m6: nothing was created by a request to a route/template ISB does not have; calling it
    ambiguous cost a 30-minute operator path."""
    client, _ = make_client(http_error(404, {"message": "Not Found"}))

    with pytest.raises(IsbError) as err:
        client.request_lease(user_email="a@example.com", template_id=TEMPLATE, correlation="cab-lease:L-1")

    assert err.value.code == "rejected" and err.value.http_status == 404


def test_a_404_on_a_read_is_still_not_found():
    client, _ = make_client(http_error(404, {}))

    with pytest.raises(IsbError) as err:
        client.get_lease(LEASE_ID_ASCII)

    assert err.value.code == "not_found"


# --- from_config ---------------------------------------------------------------------------------


@pytest.fixture
def config(monkeypatch):
    values = {"isb_api_url": BASE, "isb_m2m_role_arn": ROLE}
    monkeypatch.setattr(isb_client, "get_config_value", lambda key: values.get(key))
    monkeypatch.setattr(isb_client, "_get_ssm_secret", lambda *_a: EXTERNAL_ID)
    return values


def test_from_config_builds_a_client_from_config_and_the_ssm_external_id(config):
    client = IsbClient.from_config()

    assert isinstance(client, IsbClient)
    assert EXTERNAL_ID not in repr(client)


@pytest.mark.parametrize("missing", ["isb_api_url", "isb_m2m_role_arn"])
def test_from_config_fails_closed_when_a_config_key_is_missing(config, missing):
    config.pop(missing)

    with pytest.raises(IsbError) as err:
        IsbClient.from_config()

    assert err.value.code == "unavailable"


@pytest.mark.parametrize("secret", [None, "", "   ", "REPLACE_ME_OUT_OF_BAND"])
def test_from_config_fails_closed_without_a_real_external_id(config, monkeypatch, secret):
    monkeypatch.setattr(isb_client, "_get_ssm_secret", lambda *_a: secret)

    with pytest.raises(IsbError) as err:
        IsbClient.from_config()

    assert err.value.code == "unavailable"


@pytest.mark.parametrize("failure", [KeyError("SSM_ISB_EXTERNAL_ID"), RuntimeError("boom with the-secret")])
def test_from_config_fails_closed_when_the_external_id_cannot_be_read(config, monkeypatch, failure):
    def boom(*_args):
        raise failure

    monkeypatch.setattr(isb_client, "_get_ssm_secret", boom)

    with pytest.raises(IsbError) as err:
        IsbClient.from_config()

    assert err.value.code == "unavailable"
    assert "the-secret" not in str(err.value)


def test_from_config_refuses_a_non_https_url(config):
    config["isb_api_url"] = f"http://{HOST}/prod/"

    with pytest.raises(IsbError) as err:
        IsbClient.from_config()

    assert err.value.code == "unavailable"
