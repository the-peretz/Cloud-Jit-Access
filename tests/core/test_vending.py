"""Tests for src/core/vending.py -- the guard chain + fail-closed STS wrapper.

Stubs ``dynamo_service.get_access_request``, ``tombstones_service.is_grant_tombstoned``,
and ``boto3.client`` (patched on ``src.core.vending.boto3`` -- the module's own
bound reference, mirroring ``tests/services/providers/test_aws_verification.py``'s
``@patch("src.services.providers.aws._get_client")`` style of patching on the
module under test rather than the library itself).

Every refusal-code test builds a row that ALSO violates every guard later in
the chain, so a passing test proves ordering, not just that some guard fires.
"""

import json
import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError, ParamValidationError

from src.core import vending
from src.core.agent_facts import sha256_hex
from src.core.vending import VendRefused, _assume_with_policy, requester_ref_for, vend

# --------------------------------------------------------------------------
# Fixtures / helpers
# --------------------------------------------------------------------------

OWNER_EMAIL = "Owner@Acme.Example"
REQUEST_ID = "agent-req-1"
ACCOUNT_ID = "900000001002"

# A distinctive marker baked into the policy body -- the caplog scan asserts
# this exact string never appears in any log line, proving the policy body
# itself (not just the words "secret"/"credentials") never leaks.
_POLICY_BODY_MARKER = "s3:GetObjectDoNotLogThisActionMarker9f3a"

VALID_POLICY = json.dumps(
    {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": _POLICY_BODY_MARKER, "Resource": "*"}]}
)
VALID_POLICY_SHA256 = sha256_hex(VALID_POLICY)

EXTERNAL_ID_VALUE = "test-external-id-DoNotLogThisValue"


@dataclass
class _FakeRow:
    """Minimal stand-in for src.models.request.AccessRequest -- only the
    attributes vend() actually reads."""

    request_id: str
    user_email: str | None
    grant_kind: str | None
    cloud_provider: str | None
    vending_generation: str | None
    status: str | None
    request_facts_json: str | None
    request_facts_sha256: str | None
    expires_at: str | None
    sandbox_lease_id: str | None = None


def _facts(
    *,
    compiled_session_policy=VALID_POLICY,
    account_id=ACCOUNT_ID,
    credential_ttl_class="read",
    vending_generation="v1",
) -> str:
    return json.dumps(
        {
            "compiled_session_policy": compiled_session_policy,
            "compiled_session_policy_sha256": sha256_hex(compiled_session_policy),
            "account_id": account_id,
            "credential_ttl_class": credential_ttl_class,
            "vending_generation": vending_generation,
        },
        sort_keys=True,
    )


def _future_iso(seconds: int) -> str:
    return (datetime.now(UTC) + timedelta(seconds=seconds)).isoformat()


def _past_iso(seconds: int = 60) -> str:
    return (datetime.now(UTC) - timedelta(seconds=seconds)).isoformat()


def _valid_row(**overrides) -> _FakeRow:
    """A row that clears every guard -- tests override exactly one field
    (plus, for ordering tests, every LATER field) to isolate one refusal."""
    facts_json = _facts()
    defaults = {
        "request_id": REQUEST_ID,
        "user_email": OWNER_EMAIL,
        "grant_kind": "agent_session",
        "cloud_provider": "aws",
        "vending_generation": "v1",
        "status": "approved",
        "request_facts_json": facts_json,
        "request_facts_sha256": sha256_hex(facts_json),
        "expires_at": _future_iso(3600),
    }
    defaults.update(overrides)
    return _FakeRow(**defaults)


@pytest.fixture(autouse=True)
def _reset_module_state():
    # vending.py deliberately builds no module-level client cache, but this
    # keeps the test file robust if that ever changes.
    vending._HUB_SESSIONS.clear()
    yield
    vending._HUB_SESSIONS.clear()


@pytest.fixture
def stub_row():
    with patch.object(vending.dynamo_service, "get_access_request") as m:
        yield m


@pytest.fixture
def stub_tombstone():
    with patch.object(vending.tombstones_service, "is_grant_tombstoned", return_value=False) as m:
        yield m


@pytest.fixture
def stub_external_id(monkeypatch):
    monkeypatch.setenv("AGENT_VENDOR_EXTERNAL_ID", EXTERNAL_ID_VALUE)
    monkeypatch.delenv("SSM_AGENT_VENDOR_EXTERNAL_ID", raising=False)


@pytest.fixture
def stub_sts_success():
    """Patch boto3.client so any call returns a fake STS client whose
    assume_role returns realistic-shaped, but obviously-fake, credentials."""
    fake_sts = MagicMock()
    fake_sts.assume_role.return_value = {
        "Credentials": {
            "AccessKeyId": "AKIAFAKEACCESSKEY01",
            "SecretAccessKey": "FAKESECRETKEYVALUEDONOTLOG1234567890",
            "SessionToken": "FAKESESSIONTOKENDONOTLOG",
            "Expiration": datetime.now(UTC) + timedelta(seconds=1800),
        }
    }
    with patch.object(vending, "boto3") as fake_boto3:
        fake_boto3.client.return_value = fake_sts
        yield fake_boto3, fake_sts


def _boto3_never_touched(fake_boto3):
    fake_boto3.client.assert_not_called()


# --------------------------------------------------------------------------
# Guard chain refusals -- each row violates its guard AND every later guard,
# proving order.
# --------------------------------------------------------------------------


class TestGuardChainRefusals:
    def test_row_not_found(self, stub_row, stub_tombstone):
        stub_row.return_value = None
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "not_found_or_not_owner"

    def test_wrong_owner_same_code_as_not_found(self, stub_row, stub_tombstone):
        # Also wrong grant_kind, wrong generation, not approved, bad facts,
        # expired -- proves ownership is checked FIRST, before any of those.
        row = _valid_row(
            user_email="someone-else@acme.example",
            grant_kind="normal",
            vending_generation="none",
            status="pending",
            request_facts_json="not json",
            request_facts_sha256="deadbeef",
            expires_at=_past_iso(),
        )
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "not_found_or_not_owner"

    def test_owner_check_is_case_insensitive(self, stub_row, stub_tombstone, stub_external_id, stub_sts_success):
        row = _valid_row(user_email="OWNER@acme.example")
        stub_row.return_value = row
        result = vend(REQUEST_ID, "owner@ACME.EXAMPLE")
        assert result["access_key_id"]

    def test_wrong_grant_kind(self, stub_row, stub_tombstone):
        # Also wrong generation, not approved, bad facts, expired.
        row = _valid_row(
            grant_kind="normal",
            vending_generation="none",
            status="pending",
            request_facts_json="not json",
            request_facts_sha256="deadbeef",
            expires_at=_past_iso(),
        )
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "wrong_grant_kind"

    def test_provider_not_vendable(self, stub_row, stub_tombstone):
        """Tasks 22/23: an UNRECOGNIZED-provider row (no dispatch target)
        must be refused honestly with its own code, before ever reaching
        the generation/approval/digest/expiry guards -- also wrong
        generation, not approved, bad facts, expired. Tencent/Alicloud are
        now dispatch targets, not refusals -- see
        TestTencentDispatch/TestAlicloudDispatch below."""
        row = _valid_row(
            cloud_provider="gcp",
            vending_generation="none",
            status="pending",
            request_facts_json="not json",
            request_facts_sha256="deadbeef",
            expires_at=_past_iso(),
        )
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "provider_not_vendable"

    @pytest.mark.parametrize("provider", ["gcp", None, ""])
    def test_provider_not_vendable_covers_every_unrecognized_value(self, stub_row, stub_tombstone, provider):
        """Tencent/Alicloud dropped from this parametrize (Tasks 22/23 gave
        them dispatch targets) -- only values with no _DISPATCH entry at all
        belong here now."""
        row = _valid_row(cloud_provider=provider)
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "provider_not_vendable"

    def test_aws_provider_clears_the_guard_and_proceeds(
        self,
        stub_row,
        stub_tombstone,
        stub_external_id,
        stub_sts_success,
    ):
        """Companion positive case: cloud_provider="aws" must not be
        spuriously rejected -- a fully-valid aws row still vends end to end."""
        row = _valid_row(cloud_provider="aws")
        stub_row.return_value = row
        result = vend(REQUEST_ID, OWNER_EMAIL)
        assert result["access_key_id"]


# --------------------------------------------------------------------------
# Tasks 22/23: provider dispatch reaches the right target with the SAME
# verified facts every provider gets. The dispatch targets' own SDK-shaped
# behavior (URL-encoding, inline policy, error mapping, credential/env_export
# shape) is covered in tests/services/providers/test_tencent_agent_vend.py
# and test_alicloud_agent_vend.py -- these tests only pin that vend()'s
# dispatch itself reaches the right callable with the right arguments.
# --------------------------------------------------------------------------


class TestProviderDispatch:
    TENCENT_ACCOUNT_ID = "900000001004"
    ALICLOUD_ACCOUNT_ID = "9000000010057081"

    def test_dispatch_and_account_id_pattern_maps_stay_in_sync(self):
        """vend() indexes _ACCOUNT_ID_PATTERNS[row.cloud_provider] guarded
        only by row.cloud_provider being a _DISPATCH key (guard 3 already
        proved that much) -- if a provider were ever added to one map and
        not the other, that lookup raises a raw KeyError out of vend(),
        which the module docstring says must never happen (every escaping
        exception is supposed to be a VendRefused). This test is the one
        place that would catch that drift before it reaches guard 8."""
        assert set(vending._DISPATCH) == set(vending._ACCOUNT_ID_PATTERNS)

    def _fake_result(self):
        return {
            "access_key_id": "fake-access-key",
            "secret_access_key": "fake-secret",
            "session_token": "fake-token",
            "expiration": "2026-01-01T00:00:00+00:00",
            "env_export": "export FAKE=1",
        }

    def test_tencent_row_dispatches_to_vend_tencent_with_verified_facts(
        self,
        stub_row,
        stub_tombstone,
    ):
        facts_json = _facts(account_id=self.TENCENT_ACCOUNT_ID, credential_ttl_class="read")
        row = _valid_row(
            cloud_provider="tencent",
            request_facts_json=facts_json,
            request_facts_sha256=sha256_hex(facts_json),
            # Well above the 3600s read ceiling, so duration_seconds is
            # pinned by the ttl_class ceiling, not by remaining wall-clock
            # time (which would otherwise vary by a second or two of test
            # execution and flake this exact-equality assertion).
            expires_at=_future_iso(10_000),
        )
        stub_row.return_value = row

        fake_vend_tencent = MagicMock(return_value=self._fake_result())
        with patch.dict(vending._DISPATCH, {"tencent": fake_vend_tencent}):
            result = vend(REQUEST_ID, OWNER_EMAIL)

        assert result == self._fake_result()
        fake_vend_tencent.assert_called_once()
        _, kwargs = fake_vend_tencent.call_args
        assert kwargs["account_id"] == self.TENCENT_ACCOUNT_ID
        assert kwargs["policy_json"] == VALID_POLICY
        assert kwargs["policy_sha256"] == VALID_POLICY_SHA256
        assert kwargs["request_id"] == REQUEST_ID
        assert kwargs["requester_ref"] == requester_ref_for(OWNER_EMAIL)
        assert kwargs["duration_seconds"] == vending._READ_TTL_SECONDS
        # AWS-only: ExternalId is never read/passed for a non-aws dispatch.
        assert kwargs["external_id"] is None

    def test_alicloud_row_dispatches_to_vend_alicloud_with_verified_facts(
        self,
        stub_row,
        stub_tombstone,
    ):
        facts_json = _facts(account_id=self.ALICLOUD_ACCOUNT_ID, credential_ttl_class="write")
        row = _valid_row(
            cloud_provider="alicloud",
            request_facts_json=facts_json,
            request_facts_sha256=sha256_hex(facts_json),
            # See the tencent dispatch test's identical comment.
            expires_at=_future_iso(10_000),
        )
        stub_row.return_value = row

        fake_vend_alicloud = MagicMock(return_value=self._fake_result())
        # Patches BOTH maps -- guard 8's account_id-shape check
        # (_ACCOUNT_ID_PATTERNS) is keyed on the same row.cloud_provider as
        # the dispatch itself, so a test exercising an "alicloud" row must
        # patch both in lockstep, exactly like a real deployment's two maps
        # are kept in lockstep (see test_dispatch_and_account_id_pattern_
        # maps_stay_in_sync above).
        with (
            patch.dict(vending._DISPATCH, {"alicloud": fake_vend_alicloud}),
            patch.dict(vending._ACCOUNT_ID_PATTERNS, {"alicloud": re.compile(r"\d{6,20}")}),
        ):
            result = vend(REQUEST_ID, OWNER_EMAIL)

        assert result == self._fake_result()
        fake_vend_alicloud.assert_called_once()
        _, kwargs = fake_vend_alicloud.call_args
        assert kwargs["account_id"] == self.ALICLOUD_ACCOUNT_ID
        assert kwargs["policy_json"] == VALID_POLICY
        assert kwargs["policy_sha256"] == VALID_POLICY_SHA256
        assert kwargs["request_id"] == REQUEST_ID
        assert kwargs["requester_ref"] == requester_ref_for(OWNER_EMAIL)
        assert kwargs["duration_seconds"] == vending._WRITE_TTL_SECONDS
        assert kwargs["external_id"] is None

    def test_tencent_dispatch_composes_end_to_end_with_the_real_module(
        self,
        stub_row,
        stub_tombstone,
    ):
        """Uses the REAL vend_tencent in _DISPATCH (never patched) -- only
        the Tencent SDK client one layer lower is stubbed. Proves vend()'s
        call-site kwargs and vend_tencent's own parameter names/return
        shape actually compose, not just that a MagicMock accepted
        whatever vend() sent it (the mocked-target tests above prove
        dispatch ROUTING; this proves the two modules' real interfaces
        agree)."""
        cam_policy = json.dumps(
            {
                "version": "2.0",
                "statement": [{"sid": "s1", "effect": "allow", "action": "cvm:DescribeInstances", "resource": "*"}],
            }
        )
        facts_json = _facts(
            compiled_session_policy=cam_policy,
            account_id=self.TENCENT_ACCOUNT_ID,
            credential_ttl_class="read",
        )
        row = _valid_row(
            cloud_provider="tencent",
            request_facts_json=facts_json,
            request_facts_sha256=sha256_hex(facts_json),
            expires_at=_future_iso(10_000),
        )
        stub_row.return_value = row

        fake_sts_client = MagicMock()
        fake_response = MagicMock()
        fake_response.Credentials.TmpSecretId = "AKID-REAL-PATH"
        fake_response.Credentials.TmpSecretKey = "SECRET-REAL-PATH"
        fake_response.Credentials.Token = "TOKEN-REAL-PATH"
        fake_response.Expiration = (datetime.now(UTC) + timedelta(seconds=1800)).isoformat()
        fake_sts_client.AssumeRole.return_value = fake_response

        # One layer lower than _DISPATCH: the real vend_tencent stays wired
        # in vending._DISPATCH["tencent"]; only tencent_agent_vend's own SDK
        # client construction is stubbed.
        with patch(
            "src.services.providers.tencent_agent_vend.sts_client.StsClient",
            return_value=fake_sts_client,
        ):
            result = vend(REQUEST_ID, OWNER_EMAIL)

        assert result["access_key_id"] == "AKID-REAL-PATH"
        assert result["secret_access_key"] == "SECRET-REAL-PATH"
        assert result["session_token"] == "TOKEN-REAL-PATH"
        assert "TENCENTCLOUD_SECRET_ID=AKID-REAL-PATH" in result["env_export"]

        request = fake_sts_client.AssumeRole.call_args[0][0]
        assert request.RoleArn == f"qcs::cam::uin/{self.TENCENT_ACCOUNT_ID}:roleName/cab-agent-vendor"
        assert request.RoleSessionName == f"cab-{REQUEST_ID}"
        assert request.DurationSeconds == vending._READ_TTL_SECONDS

    def test_alicloud_dispatch_composes_end_to_end_with_the_real_module(
        self,
        stub_row,
        stub_tombstone,
    ):
        """Same shape as the Tencent composition test above -- the REAL
        vend_alicloud stays wired in _DISPATCH; only the Alicloud SDK
        client one layer lower is stubbed."""
        ram_policy = json.dumps(
            {
                "Version": "1",
                "Statement": [{"Sid": "s1", "Effect": "Allow", "Action": "ecs:DescribeInstances", "Resource": "*"}],
            }
        )
        facts_json = _facts(
            compiled_session_policy=ram_policy,
            account_id=self.ALICLOUD_ACCOUNT_ID,
            credential_ttl_class="write",
        )
        row = _valid_row(
            cloud_provider="alicloud",
            request_facts_json=facts_json,
            request_facts_sha256=sha256_hex(facts_json),
            expires_at=_future_iso(10_000),
        )
        stub_row.return_value = row

        fake_sts_client = MagicMock()
        fake_response = MagicMock()
        fake_response.body.credentials.access_key_id = "AK-REAL-PATH"
        fake_response.body.credentials.access_key_secret = "SECRET-REAL-PATH"
        fake_response.body.credentials.security_token = "TOKEN-REAL-PATH"
        fake_response.body.credentials.expiration = (datetime.now(UTC) + timedelta(seconds=1800)).isoformat()
        fake_sts_client.assume_role.return_value = fake_response

        # One layer lower than _DISPATCH: the real vend_alicloud stays
        # wired in vending._DISPATCH["alicloud"]; only alicloud_agent_
        # vend's own SDK client construction is stubbed. _ACCOUNT_ID_
        # PATTERNS already carries a real "alicloud" entry (Task 23), so
        # no patch.dict is needed here, unlike the mocked-target tests
        # above.
        with patch(
            "src.services.providers.alicloud_agent_vend.StsClient",
            return_value=fake_sts_client,
        ):
            result = vend(REQUEST_ID, OWNER_EMAIL)

        assert result["access_key_id"] == "AK-REAL-PATH"
        assert result["secret_access_key"] == "SECRET-REAL-PATH"
        assert result["session_token"] == "TOKEN-REAL-PATH"
        assert "ALIBABA_CLOUD_ACCESS_KEY_ID=AK-REAL-PATH" in result["env_export"]

        request = fake_sts_client.assume_role.call_args[0][0]
        assert request.role_arn == f"acs:ram::{self.ALICLOUD_ACCOUNT_ID}:role/cab-agent-vendor"
        assert request.role_session_name == f"cab-{REQUEST_ID}"
        assert request.duration_seconds == vending._WRITE_TTL_SECONDS

    def test_tencent_account_id_16_digits_not_malformed(self, stub_row, stub_tombstone):
        """Tencent/Alicloud account ids are NOT fixed-width like AWS's --
        this platform's own real Alicloud account id
        (dev-1/9000000010057081) is 16 digits; a 12-digit-only pattern
        would wrongly refuse it as malformed_facts."""
        facts_json = _facts(account_id=self.ALICLOUD_ACCOUNT_ID)
        row = _valid_row(
            cloud_provider="alicloud",
            request_facts_json=facts_json,
            request_facts_sha256=sha256_hex(facts_json),
        )
        stub_row.return_value = row
        fake_vend_alicloud = MagicMock(return_value=self._fake_result())
        with (
            patch.dict(vending._DISPATCH, {"alicloud": fake_vend_alicloud}),
            patch.dict(vending._ACCOUNT_ID_PATTERNS, {"alicloud": re.compile(r"\d{6,20}")}),
        ):
            result = vend(REQUEST_ID, OWNER_EMAIL)
        assert result == self._fake_result()

    def test_tencent_non_digit_account_id_is_malformed_facts(self, stub_row, stub_tombstone):
        facts_json = _facts(account_id="not-a-uin")
        row = _valid_row(
            cloud_provider="tencent",
            request_facts_json=facts_json,
            request_facts_sha256=sha256_hex(facts_json),
        )
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "malformed_facts"

    def test_aws_row_still_uses_real_aws_account_id_pattern(self, stub_row, stub_tombstone):
        """A 16-digit account_id (valid for tencent/alicloud) must still be
        refused malformed_facts for an aws row -- account_id shape stays
        strict per-provider, not loosened globally."""
        facts_json = _facts(account_id=self.ALICLOUD_ACCOUNT_ID)
        row = _valid_row(
            cloud_provider="aws",
            request_facts_json=facts_json,
            request_facts_sha256=sha256_hex(facts_json),
        )
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "malformed_facts"

    def test_not_vendable_generation(self, stub_row, stub_tombstone):
        # Also not approved, bad facts, expired -- generation still wins.
        row = _valid_row(
            vending_generation="none",
            status="pending",
            request_facts_json="not json",
            request_facts_sha256="deadbeef",
            expires_at=_past_iso(),
        )
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "not_vendable_generation"

    def test_not_vendable_generation_reads_row_column_not_facts(self, stub_row, stub_tombstone):
        """Facts claim v1, row column says none -- row column must win
        (facts are untrusted before the digest check, which is later)."""
        facts_json = _facts(vending_generation="v1")
        row = _valid_row(
            vending_generation="none",
            request_facts_json=facts_json,
            request_facts_sha256=sha256_hex(facts_json),
        )
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "not_vendable_generation"

    def test_an_expired_agent_row_is_refused_as_grant_expired(self, stub_row, stub_tombstone):
        stub_row.return_value = _valid_row(status="expired", expires_at=_past_iso())
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "grant_expired"

    def test_not_approved(self, stub_row, stub_tombstone):
        # Also bad facts, expired.
        row = _valid_row(
            status="pending",
            request_facts_json="not json",
            request_facts_sha256="deadbeef",
            expires_at=_past_iso(),
        )
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "not_approved"

    def test_facts_digest_mismatch_wrong_hash(self, stub_row, stub_tombstone):
        # Also expired.
        row = _valid_row(request_facts_sha256="0" * 64, expires_at=_past_iso())
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "facts_digest_mismatch"

    def test_facts_digest_mismatch_missing_json(self, stub_row, stub_tombstone):
        row = _valid_row(request_facts_json=None, expires_at=_past_iso())
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "facts_digest_mismatch"

    def test_facts_digest_mismatch_missing_sha(self, stub_row, stub_tombstone):
        row = _valid_row(request_facts_sha256=None, expires_at=_past_iso())
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "facts_digest_mismatch"

    def test_facts_digest_matches_but_not_json(self, stub_row, stub_tombstone):
        """Digest proves the BYTES match, not that they parse."""
        bad_json = "not actually json"
        row = _valid_row(request_facts_json=bad_json, request_facts_sha256=sha256_hex(bad_json))
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "facts_digest_mismatch"

    def test_grant_expired_past(self, stub_row, stub_tombstone):
        row = _valid_row(expires_at=_past_iso())
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "grant_expired"

    def test_grant_expired_missing(self, stub_row, stub_tombstone):
        row = _valid_row(expires_at=None)
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "grant_expired"

    def test_grant_expired_garbage_string(self, stub_row, stub_tombstone):
        row = _valid_row(expires_at="not-a-timestamp")
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "grant_expired"

    def test_grant_expired_naive_datetime(self, stub_row, stub_tombstone):
        naive_future = (datetime.now(UTC) + timedelta(hours=1)).replace(tzinfo=None)
        row = _valid_row(expires_at=naive_future.isoformat())
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "grant_expired"

    def test_grant_nearly_expired(self, stub_row, stub_tombstone):
        row = _valid_row(expires_at=_future_iso(500))
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "grant_nearly_expired"

    def test_grant_nearly_expired_boundary_just_under_floor(self, stub_row, stub_tombstone):
        row = _valid_row(expires_at=_future_iso(899))
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "grant_nearly_expired"

    def test_tombstoned(self, stub_row, stub_external_id):
        row = _valid_row()
        stub_row.return_value = row
        with (
            patch.object(vending.tombstones_service, "is_grant_tombstoned", return_value=True),
            pytest.raises(VendRefused) as exc,
        ):
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "tombstoned"

    def test_tombstone_check_is_strongly_consistent_by_key(self, stub_row, stub_external_id):
        row = _valid_row()
        stub_row.return_value = row
        with (
            patch.object(vending.tombstones_service, "is_grant_tombstoned", return_value=False) as mock_check,
            patch.object(vending, "boto3") as fake_boto3,
        ):
            fake_boto3.client.return_value.assume_role.return_value = {
                "Credentials": {
                    "AccessKeyId": "AKIA",
                    "SecretAccessKey": "SECRET",
                    "SessionToken": "TOKEN",
                    "Expiration": datetime.now(UTC) + timedelta(seconds=1800),
                }
            }
            vend(REQUEST_ID, OWNER_EMAIL)
        mock_check.assert_called_once_with(REQUEST_ID)


# --------------------------------------------------------------------------
# Wrapper-level refusal (policy_missing_or_empty) -- proves boto3/SSM are
# NEVER touched when the policy fails validation.
# --------------------------------------------------------------------------


class TestAssumeWithPolicyRefusesBeforeAnyCall:
    def _call(self, **overrides):
        kwargs = {
            "account_id": ACCOUNT_ID,
            "policy_json": VALID_POLICY,
            "policy_sha256": VALID_POLICY_SHA256,
            "duration_seconds": 1800,
            "request_id": REQUEST_ID,
            "requester_ref": "ref123",
        }
        kwargs.update(overrides)
        return _assume_with_policy(**kwargs)

    def test_empty_policy_json(self):
        with patch.object(vending, "boto3") as fake_boto3, pytest.raises(VendRefused) as exc:
            self._call(policy_json="")
        assert exc.value.code == "policy_missing_or_empty"
        _boto3_never_touched(fake_boto3)

    def test_none_policy_json(self):
        with patch.object(vending, "boto3") as fake_boto3, pytest.raises(VendRefused) as exc:
            self._call(policy_json=None)
        assert exc.value.code == "policy_missing_or_empty"
        _boto3_never_touched(fake_boto3)

    def test_non_json_policy(self):
        with patch.object(vending, "boto3") as fake_boto3, pytest.raises(VendRefused) as exc:
            self._call(policy_json="not json at all")
        assert exc.value.code == "policy_missing_or_empty"
        _boto3_never_touched(fake_boto3)

    def test_json_but_not_a_dict(self):
        with patch.object(vending, "boto3") as fake_boto3, pytest.raises(VendRefused) as exc:
            self._call(policy_json=json.dumps([1, 2, 3]))
        assert exc.value.code == "policy_missing_or_empty"
        _boto3_never_touched(fake_boto3)

    def test_dict_missing_statement(self):
        bad = json.dumps({"Version": "2012-10-17"})
        with patch.object(vending, "boto3") as fake_boto3, pytest.raises(VendRefused) as exc:
            self._call(policy_json=bad, policy_sha256=sha256_hex(bad))
        assert exc.value.code == "policy_missing_or_empty"
        _boto3_never_touched(fake_boto3)

    def test_dict_empty_statement_list(self):
        bad = json.dumps({"Version": "2012-10-17", "Statement": []})
        with patch.object(vending, "boto3") as fake_boto3, pytest.raises(VendRefused) as exc:
            self._call(policy_json=bad, policy_sha256=sha256_hex(bad))
        assert exc.value.code == "policy_missing_or_empty"
        _boto3_never_touched(fake_boto3)

    def test_digest_mismatch(self):
        with patch.object(vending, "boto3") as fake_boto3, pytest.raises(VendRefused) as exc:
            self._call(policy_sha256="0" * 64)
        assert exc.value.code == "policy_missing_or_empty"
        _boto3_never_touched(fake_boto3)

    def test_digest_missing(self):
        with patch.object(vending, "boto3") as fake_boto3, pytest.raises(VendRefused) as exc:
            self._call(policy_sha256=None)
        assert exc.value.code == "policy_missing_or_empty"
        _boto3_never_touched(fake_boto3)


# --------------------------------------------------------------------------
# policy_missing_or_empty reached THROUGH vend(), not just via a direct
# _assume_with_policy() call -- pins the full guard chain -> wrapper path.
# --------------------------------------------------------------------------


class TestPolicyRefusalReachedThroughVend:
    def test_non_json_compiled_policy_refuses_before_any_boto3_call(self, stub_row, stub_tombstone, stub_external_id):
        """A row whose facts digest matches (so it clears malformed_facts --
        that guard checks the policy is a non-empty STRING, not that it
        parses as JSON) but whose compiled_session_policy is not valid JSON
        must still be refused, from inside vend()'s call into
        _assume_with_policy, with boto3 never touched."""
        non_json_policy = "not actually a json policy document"
        facts_json = _facts(compiled_session_policy=non_json_policy)
        row = _valid_row(request_facts_json=facts_json, request_facts_sha256=sha256_hex(facts_json))
        stub_row.return_value = row

        with patch.object(vending, "boto3") as fake_boto3, pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)

        assert exc.value.code == "policy_missing_or_empty"
        _boto3_never_touched(fake_boto3)


# --------------------------------------------------------------------------
# STS call shape: tags, duration, session name, source identity.
# --------------------------------------------------------------------------


class TestStsCallShape:
    def test_call_shape(self, stub_external_id):
        fake_sts = MagicMock()
        fake_sts.assume_role.return_value = {
            "Credentials": {
                "AccessKeyId": "AKIA",
                "SecretAccessKey": "SECRET",
                "SessionToken": "TOKEN",
                "Expiration": datetime.now(UTC) + timedelta(seconds=1800),
            }
        }
        with patch.object(vending, "boto3") as fake_boto3:
            fake_boto3.client.return_value = fake_sts
            _assume_with_policy(
                account_id=ACCOUNT_ID,
                policy_json=VALID_POLICY,
                policy_sha256=VALID_POLICY_SHA256,
                duration_seconds=1234,
                request_id=REQUEST_ID,
                requester_ref="myref",
            )

        fake_boto3.client.assert_called_once_with("sts")
        _, kwargs = fake_sts.assume_role.call_args
        assert kwargs["RoleArn"] == f"arn:aws:iam::{ACCOUNT_ID}:role/cab-agent-vendor"
        assert kwargs["RoleSessionName"] == f"cab-{REQUEST_ID}"
        assert kwargs["Policy"] == VALID_POLICY
        assert kwargs["DurationSeconds"] == 1234
        assert kwargs["ExternalId"] == EXTERNAL_ID_VALUE
        assert kwargs["SourceIdentity"] == "myref"
        assert kwargs["Tags"] == [
            {"Key": "requester_ref", "Value": "myref"},
            {"Key": "request_id", "Value": REQUEST_ID},
            {"Key": "agent", "Value": "true"},
        ]

    def test_session_name_truncated_to_64_chars(self, stub_external_id):
        long_request_id = "r" * 200
        fake_sts = MagicMock()
        fake_sts.assume_role.return_value = {
            "Credentials": {
                "AccessKeyId": "AKIA",
                "SecretAccessKey": "SECRET",
                "SessionToken": "TOKEN",
                "Expiration": datetime.now(UTC) + timedelta(seconds=1800),
            }
        }
        with patch.object(vending, "boto3") as fake_boto3:
            fake_boto3.client.return_value = fake_sts
            _assume_with_policy(
                account_id=ACCOUNT_ID,
                policy_json=VALID_POLICY,
                policy_sha256=VALID_POLICY_SHA256,
                duration_seconds=900,
                request_id=long_request_id,
                requester_ref="ref",
            )
        _, kwargs = fake_sts.assume_role.call_args
        assert len(kwargs["RoleSessionName"]) == 64


class TestPackedPolicyTooLarge:
    def test_maps_to_refusal_code_no_raw_aws_text(self, stub_external_id):
        error = ClientError(
            {"Error": {"Code": "PackedPolicyTooLarge", "Message": "policy document exceeds 2048 bytes"}},
            "AssumeRole",
        )
        fake_sts = MagicMock()
        fake_sts.assume_role.side_effect = error
        with patch.object(vending, "boto3") as fake_boto3:
            fake_boto3.client.return_value = fake_sts
            with pytest.raises(VendRefused) as exc:
                _assume_with_policy(
                    account_id=ACCOUNT_ID,
                    policy_json=VALID_POLICY,
                    policy_sha256=VALID_POLICY_SHA256,
                    duration_seconds=900,
                    request_id=REQUEST_ID,
                    requester_ref="ref",
                )
        assert exc.value.code == "packed_policy_too_large"
        assert "2048" not in exc.value.message
        assert "exceeds" not in exc.value.message

    def test_other_client_error_maps_to_generic_sts_failure(self, stub_external_id):
        error = ClientError(
            {
                "Error": {
                    "Code": "AccessDenied",
                    "Message": "arn:aws:iam::123456789012:role/secret-detail not authorized",
                }
            },
            "AssumeRole",
        )
        fake_sts = MagicMock()
        fake_sts.assume_role.side_effect = error
        with patch.object(vending, "boto3") as fake_boto3:
            fake_boto3.client.return_value = fake_sts
            with pytest.raises(VendRefused) as exc:
                _assume_with_policy(
                    account_id=ACCOUNT_ID,
                    policy_json=VALID_POLICY,
                    policy_sha256=VALID_POLICY_SHA256,
                    duration_seconds=900,
                    request_id=REQUEST_ID,
                    requester_ref="ref",
                )
        assert exc.value.code == "sts_failure"
        assert "123456789012" not in exc.value.message
        assert "secret-detail" not in exc.value.message
        assert "not authorized" not in exc.value.message


# --------------------------------------------------------------------------
# External ID acquisition: SSM branch, direct-env-var branch, typed refusal.
# Mirrors tests/api/oauth/test_oauth_broker_config.py's pattern for the same
# SSM_*-env-var-names-a-param / else-direct-env-var shape.
# --------------------------------------------------------------------------


class TestExternalIdAcquisition:
    def test_direct_env_var_branch(self, monkeypatch):
        monkeypatch.setenv("AGENT_VENDOR_EXTERNAL_ID", "direct-value")
        monkeypatch.delenv("SSM_AGENT_VENDOR_EXTERNAL_ID", raising=False)
        assert vending._read_external_id() == "direct-value"

    def test_ssm_branch_used_when_ssm_param_env_var_is_set(self, monkeypatch):
        monkeypatch.setenv("SSM_AGENT_VENDOR_EXTERNAL_ID", "/cloud-access-bot/agent-vendor-external-id")
        monkeypatch.delenv("AGENT_VENDOR_EXTERNAL_ID", raising=False)

        class _FakeSsmClient:
            def get_parameter(self, Name, WithDecryption):
                assert Name == "/cloud-access-bot/agent-vendor-external-id"
                assert WithDecryption is True
                return {"Parameter": {"Value": "ssm-external-id-value"}}

        with patch.object(vending.boto3, "client", return_value=_FakeSsmClient()):
            assert vending._read_external_id() == "ssm-external-id-value"

    def test_ssm_client_error_refuses_external_id_unavailable(self, monkeypatch):
        monkeypatch.setenv("SSM_AGENT_VENDOR_EXTERNAL_ID", "/some/sensitive/parameter/path")

        class _RaisingSsmClient:
            def get_parameter(self, Name, WithDecryption):
                raise ClientError(
                    {"Error": {"Code": "ParameterNotFound", "Message": "/some/sensitive/parameter/path not found"}},
                    "GetParameter",
                )

        with (
            patch.object(vending.boto3, "client", return_value=_RaisingSsmClient()),
            pytest.raises(VendRefused) as exc,
        ):
            vending._read_external_id()
        assert exc.value.code == "external_id_unavailable"
        assert "/some/sensitive/parameter/path" not in exc.value.message

    def test_ssm_client_error_logs_class_and_code_never_the_message(self, monkeypatch, caplog):
        monkeypatch.setenv("SSM_AGENT_VENDOR_EXTERNAL_ID", "/some/sensitive/parameter/path")

        class _RaisingSsmClient:
            def get_parameter(self, Name, WithDecryption):
                raise ClientError(
                    {"Error": {"Code": "ParameterNotFound", "Message": "/some/sensitive/parameter/path not found"}},
                    "GetParameter",
                )

        caplog.set_level(logging.DEBUG, logger="src.core.vending")
        with (
            patch.object(vending.boto3, "client", return_value=_RaisingSsmClient()),
            pytest.raises(VendRefused),
        ):
            vending._read_external_id()
        logged = "\n".join(record.getMessage() for record in caplog.records)
        assert "ClientError" in logged
        assert "ParameterNotFound" in logged
        assert "/some/sensitive/parameter/path" not in logged

    def test_missing_direct_env_var_refuses_external_id_unavailable(self, monkeypatch):
        monkeypatch.delenv("SSM_AGENT_VENDOR_EXTERNAL_ID", raising=False)
        monkeypatch.delenv("AGENT_VENDOR_EXTERNAL_ID", raising=False)
        with pytest.raises(VendRefused) as exc:
            vending._read_external_id()
        assert exc.value.code == "external_id_unavailable"

    def test_vend_refuses_before_tombstone_check_when_external_id_unavailable(self, stub_row, monkeypatch):
        """external_id_unavailable must fire before the tombstone read --
        that ordering is what keeps the tombstone check genuinely
        immediately-before-AssumeRole."""
        monkeypatch.delenv("SSM_AGENT_VENDOR_EXTERNAL_ID", raising=False)
        monkeypatch.delenv("AGENT_VENDOR_EXTERNAL_ID", raising=False)
        stub_row.return_value = _valid_row()
        with (
            patch.object(vending.tombstones_service, "is_grant_tombstoned") as mock_tombstone,
            pytest.raises(VendRefused) as exc,
        ):
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "external_id_unavailable"
        mock_tombstone.assert_not_called()


# --------------------------------------------------------------------------
# BotoCoreError containment (e.g. ParamValidationError) -- client-side
# botocore errors whose message embeds parameter VALUES, not just a code.
# --------------------------------------------------------------------------


class TestBotoCoreErrorContainment:
    def test_param_validation_error_maps_to_sts_failure_no_raw_text(self, stub_external_id):
        error = ParamValidationError(
            report=f"Invalid value for parameter Policy: '{VALID_POLICY}', must be a valid JSON policy"
        )
        fake_sts = MagicMock()
        fake_sts.assume_role.side_effect = error
        with patch.object(vending, "boto3") as fake_boto3:
            fake_boto3.client.return_value = fake_sts
            with pytest.raises(VendRefused) as exc:
                _assume_with_policy(
                    account_id=ACCOUNT_ID,
                    policy_json=VALID_POLICY,
                    policy_sha256=VALID_POLICY_SHA256,
                    duration_seconds=900,
                    request_id=REQUEST_ID,
                    requester_ref="ref",
                )
        assert exc.value.code == "sts_failure"
        assert _POLICY_BODY_MARKER not in exc.value.message
        assert "Invalid value for parameter" not in exc.value.message

    def test_param_validation_error_logs_class_never_the_message(self, stub_external_id, caplog):
        error = ParamValidationError(
            report=f"Invalid value for parameter Policy: '{VALID_POLICY}', must be a valid JSON policy"
        )
        fake_sts = MagicMock()
        fake_sts.assume_role.side_effect = error
        caplog.set_level(logging.DEBUG, logger="src.core.vending")
        with patch.object(vending, "boto3") as fake_boto3:
            fake_boto3.client.return_value = fake_sts
            with pytest.raises(VendRefused):
                _assume_with_policy(
                    account_id=ACCOUNT_ID,
                    policy_json=VALID_POLICY,
                    policy_sha256=VALID_POLICY_SHA256,
                    duration_seconds=900,
                    request_id=REQUEST_ID,
                    requester_ref="ref",
                )
        logged = "\n".join(record.getMessage() for record in caplog.records)
        assert "ParamValidationError" in logged
        assert _POLICY_BODY_MARKER not in logged
        assert "Invalid value for parameter" not in logged


# --------------------------------------------------------------------------
# malformed_facts: digest matched, but account_id/policy fields are
# missing or malformed.
# --------------------------------------------------------------------------


class TestMalformedFacts:
    def test_non_numeric_account_id(self, stub_row, stub_tombstone):
        facts_json = _facts(account_id="not-an-account-id")
        row = _valid_row(request_facts_json=facts_json, request_facts_sha256=sha256_hex(facts_json))
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "malformed_facts"

    def test_account_id_wrong_length(self, stub_row, stub_tombstone):
        facts_json = _facts(account_id="12345")
        row = _valid_row(request_facts_json=facts_json, request_facts_sha256=sha256_hex(facts_json))
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "malformed_facts"

    def test_account_id_missing(self, stub_row, stub_tombstone):
        facts = json.loads(_facts())
        del facts["account_id"]
        facts_json = json.dumps(facts, sort_keys=True)
        row = _valid_row(request_facts_json=facts_json, request_facts_sha256=sha256_hex(facts_json))
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "malformed_facts"

    def test_compiled_policy_missing(self, stub_row, stub_tombstone):
        facts = json.loads(_facts())
        del facts["compiled_session_policy"]
        facts_json = json.dumps(facts, sort_keys=True)
        row = _valid_row(request_facts_json=facts_json, request_facts_sha256=sha256_hex(facts_json))
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "malformed_facts"

    def test_compiled_policy_sha256_missing(self, stub_row, stub_tombstone):
        facts = json.loads(_facts())
        del facts["compiled_session_policy_sha256"]
        facts_json = json.dumps(facts, sort_keys=True)
        row = _valid_row(request_facts_json=facts_json, request_facts_sha256=sha256_hex(facts_json))
        stub_row.return_value = row
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "malformed_facts"

    def test_malformed_facts_wins_over_expiry_and_tombstone(self, stub_row):
        """A malformed-facts row is also nearly-expired and (if reached)
        would be tombstoned -- proves malformed_facts is checked before
        both, per the guard-chain order documented in the module."""
        facts_json = _facts(account_id="bad")
        row = _valid_row(
            request_facts_json=facts_json,
            request_facts_sha256=sha256_hex(facts_json),
            expires_at=_future_iso(100),
        )
        stub_row.return_value = row
        with (
            patch.object(vending.tombstones_service, "is_grant_tombstoned", return_value=True),
            pytest.raises(VendRefused) as exc,
        ):
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "malformed_facts"


# --------------------------------------------------------------------------
# Duration computation
# --------------------------------------------------------------------------


class TestDuration:
    def test_read_ttl_class_far_from_expiry_gets_3600_ceiling(self, stub_row, stub_tombstone, stub_external_id):
        row = _valid_row(
            request_facts_json=_facts(credential_ttl_class="read"),
            expires_at=_future_iso(10_000),
        )
        row.request_facts_sha256 = sha256_hex(row.request_facts_json)
        stub_row.return_value = row
        fake_sts = MagicMock()
        fake_sts.assume_role.return_value = {
            "Credentials": {
                "AccessKeyId": "AKIA",
                "SecretAccessKey": "SECRET",
                "SessionToken": "TOKEN",
                "Expiration": datetime.now(UTC) + timedelta(seconds=3600),
            }
        }
        with patch.object(vending, "boto3") as fake_boto3:
            fake_boto3.client.return_value = fake_sts
            vend(REQUEST_ID, OWNER_EMAIL)
        _, kwargs = fake_sts.assume_role.call_args
        assert kwargs["DurationSeconds"] == 3600
        assert isinstance(kwargs["DurationSeconds"], int)

    def test_write_ttl_class_gets_1800_ceiling(self, stub_row, stub_tombstone, stub_external_id):
        facts_json = _facts(credential_ttl_class="write")
        row = _valid_row(
            request_facts_json=facts_json,
            request_facts_sha256=sha256_hex(facts_json),
            expires_at=_future_iso(10_000),
        )
        stub_row.return_value = row
        fake_sts = MagicMock()
        fake_sts.assume_role.return_value = {
            "Credentials": {
                "AccessKeyId": "AKIA",
                "SecretAccessKey": "SECRET",
                "SessionToken": "TOKEN",
                "Expiration": datetime.now(UTC) + timedelta(seconds=1800),
            }
        }
        with patch.object(vending, "boto3") as fake_boto3:
            fake_boto3.client.return_value = fake_sts
            vend(REQUEST_ID, OWNER_EMAIL)
        _, kwargs = fake_sts.assume_role.call_args
        assert kwargs["DurationSeconds"] == 1800

    def test_duration_capped_by_seconds_until_expiry(self, stub_row, stub_tombstone, stub_external_id):
        facts_json = _facts(credential_ttl_class="read")
        row = _valid_row(
            request_facts_json=facts_json,
            request_facts_sha256=sha256_hex(facts_json),
            expires_at=_future_iso(1000),
        )
        stub_row.return_value = row
        fake_sts = MagicMock()
        fake_sts.assume_role.return_value = {
            "Credentials": {
                "AccessKeyId": "AKIA",
                "SecretAccessKey": "SECRET",
                "SessionToken": "TOKEN",
                "Expiration": datetime.now(UTC) + timedelta(seconds=1000),
            }
        }
        with patch.object(vending, "boto3") as fake_boto3:
            fake_boto3.client.return_value = fake_sts
            vend(REQUEST_ID, OWNER_EMAIL)
        _, kwargs = fake_sts.assume_role.call_args
        # Capped below the 3600 read ceiling by ~1000s remaining.
        assert 0 < kwargs["DurationSeconds"] <= 1000
        assert isinstance(kwargs["DurationSeconds"], int)


# --------------------------------------------------------------------------
# Success path
# --------------------------------------------------------------------------


class TestSuccessPath:
    def test_success_returns_expected_shape(self, stub_row, stub_tombstone, stub_external_id, stub_sts_success):
        _fake_boto3, _fake_sts = stub_sts_success
        row = _valid_row()
        stub_row.return_value = row

        result = vend(REQUEST_ID, OWNER_EMAIL)

        assert result["access_key_id"] == "AKIAFAKEACCESSKEY01"
        assert result["secret_access_key"] == "FAKESECRETKEYVALUEDONOTLOG1234567890"
        assert result["session_token"] == "FAKESESSIONTOKENDONOTLOG"
        assert isinstance(result["expiration"], str)
        datetime.fromisoformat(result["expiration"])  # parses cleanly
        assert result["partition"] == "aws"
        assert result["region"] is None

        assert result["env_export"] == (
            "export AWS_ACCESS_KEY_ID=AKIAFAKEACCESSKEY01\n"
            "export AWS_SECRET_ACCESS_KEY=FAKESECRETKEYVALUEDONOTLOG1234567890\n"
            "export AWS_SESSION_TOKEN=FAKESESSIONTOKENDONOTLOG"
        )

    def test_requester_ref_is_opaque_not_email(self, stub_row, stub_tombstone, stub_external_id, stub_sts_success):
        _fake_boto3, fake_sts = stub_sts_success
        row = _valid_row()
        stub_row.return_value = row
        vend(REQUEST_ID, OWNER_EMAIL)
        _, kwargs = fake_sts.assume_role.call_args
        source_identity = kwargs["SourceIdentity"]
        assert source_identity != OWNER_EMAIL
        assert "acme" not in source_identity.lower()
        assert "@" not in source_identity
        assert source_identity == sha256_hex(OWNER_EMAIL.casefold())[:32]
        assert len(source_identity) == 32


# --------------------------------------------------------------------------
# Fail-closed: unhandled exceptions must not escape as anything but VendRefused
# --------------------------------------------------------------------------


class TestFailClosedOnBadInput:
    def test_none_caller_email_refuses_not_found_or_not_owner(self, stub_row, stub_tombstone):
        stub_row.return_value = _valid_row()
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, None)
        assert exc.value.code == "not_found_or_not_owner"

    def test_row_user_email_none_refuses_not_found_or_not_owner(self, stub_row, stub_tombstone):
        stub_row.return_value = _valid_row(user_email=None)
        with pytest.raises(VendRefused) as exc:
            vend(REQUEST_ID, OWNER_EMAIL)
        assert exc.value.code == "not_found_or_not_owner"


# --------------------------------------------------------------------------
# Logging discipline: caplog scan across success + every refusal.
# --------------------------------------------------------------------------

_FORBIDDEN_SUBSTRINGS = [
    "secret_access_key",
    "session_token",
    "secretaccesskey",
    "sessiontoken",
    "credentials",
    "fakesecretkeyvaluedonotlog1234567890",
    "fakesessiontokendonotlog",
    "akiafakeaccesskey01",
    _POLICY_BODY_MARKER.lower(),
    EXTERNAL_ID_VALUE.lower(),
]


def _assert_no_forbidden_text(caplog):
    assert len(caplog.records) > 0, "caplog captured nothing -- scan is vacuous"
    haystacks = []
    for record in caplog.records:
        haystacks.append(record.getMessage())
        if record.args:
            haystacks.append(str(record.args))
        if record.exc_text:
            haystacks.append(record.exc_text)
    combined = "\n".join(haystacks).lower()
    for forbidden in _FORBIDDEN_SUBSTRINGS:
        assert forbidden not in combined, f"found forbidden substring {forbidden!r} in logs"


class TestLoggingDiscipline:
    def test_caplog_clean_across_success_and_every_refusal(
        self, stub_row, stub_tombstone, stub_external_id, stub_sts_success, caplog, monkeypatch
    ):
        caplog.set_level(logging.DEBUG, logger="src.core.vending")

        _fake_boto3, fake_sts = stub_sts_success

        # Success path.
        stub_row.return_value = _valid_row()
        result = vend(REQUEST_ID, OWNER_EMAIL)
        assert result["secret_access_key"]

        # Every refusal code, including ones needing a fresh row/mock shape.
        malformed_facts_json = _facts(account_id="not-an-account-id")
        refusal_rows = [
            None,  # not_found_or_not_owner (row missing)
            _valid_row(user_email="nope@acme.example"),  # not_found_or_not_owner
            _valid_row(grant_kind="normal"),  # wrong_grant_kind
            _valid_row(cloud_provider="tencent"),  # provider_not_vendable
            _valid_row(vending_generation="none"),  # not_vendable_generation
            _valid_row(status="pending"),  # not_approved
            _valid_row(request_facts_sha256="0" * 64),  # facts_digest_mismatch
            _valid_row(
                request_facts_json=malformed_facts_json,
                request_facts_sha256=sha256_hex(malformed_facts_json),
            ),  # malformed_facts
            _valid_row(expires_at=_past_iso()),  # grant_expired
            _valid_row(expires_at=_future_iso(100)),  # grant_nearly_expired
        ]
        for row in refusal_rows:
            stub_row.return_value = row
            with pytest.raises(VendRefused):
                vend(REQUEST_ID, OWNER_EMAIL)

        # external_id_unavailable refusal (both env vars absent).
        stub_row.return_value = _valid_row()
        monkeypatch.delenv("SSM_AGENT_VENDOR_EXTERNAL_ID", raising=False)
        monkeypatch.delenv("AGENT_VENDOR_EXTERNAL_ID", raising=False)
        with pytest.raises(VendRefused):
            vend(REQUEST_ID, OWNER_EMAIL)
        # Restore for the rest of this test (stub_external_id set it once at
        # fixture setup; monkeypatch.delenv above only undoes it for the
        # remainder of THIS test unless re-set here).
        monkeypatch.setenv("AGENT_VENDOR_EXTERNAL_ID", EXTERNAL_ID_VALUE)

        # Tombstoned refusal.
        stub_row.return_value = _valid_row()
        with (
            patch.object(vending.tombstones_service, "is_grant_tombstoned", return_value=True),
            pytest.raises(VendRefused),
        ):
            vend(REQUEST_ID, OWNER_EMAIL)

        # policy_missing_or_empty via the wrapper directly.
        with pytest.raises(VendRefused):
            _assume_with_policy(
                account_id=ACCOUNT_ID,
                policy_json="",
                policy_sha256=VALID_POLICY_SHA256,
                duration_seconds=900,
                request_id=REQUEST_ID,
                requester_ref="ref",
            )

        # packed_policy_too_large and generic sts_failure via ClientError.
        for error_code in ("PackedPolicyTooLarge", "AccessDenied"):
            error = ClientError(
                {"Error": {"Code": error_code, "Message": f"irrelevant {_POLICY_BODY_MARKER}"}}, "AssumeRole"
            )
            fake_sts.assume_role.side_effect = error
            with pytest.raises(VendRefused):
                _assume_with_policy(
                    account_id=ACCOUNT_ID,
                    policy_json=VALID_POLICY,
                    policy_sha256=VALID_POLICY_SHA256,
                    duration_seconds=900,
                    request_id=REQUEST_ID,
                    requester_ref="ref",
                )

        # sts_failure via BotoCoreError (ParamValidationError), whose message
        # embeds the policy body -- the exact leak channel guard 11 closes.
        param_error = ParamValidationError(report=f"Invalid value for parameter Policy: '{VALID_POLICY}'")
        fake_sts.assume_role.side_effect = param_error
        with pytest.raises(VendRefused):
            _assume_with_policy(
                account_id=ACCOUNT_ID,
                policy_json=VALID_POLICY,
                policy_sha256=VALID_POLICY_SHA256,
                duration_seconds=900,
                request_id=REQUEST_ID,
                requester_ref="ref",
            )
        fake_sts.assume_role.side_effect = None

        _assert_no_forbidden_text(caplog)
