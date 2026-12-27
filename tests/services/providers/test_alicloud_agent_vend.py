"""Tests for src/services/providers/alicloud_agent_vend.py -- the Alicloud
RAM dispatch target for src.core.vending's guard chain.

The SDK's ``StsClient`` is stubbed via
``patch("src.services.providers.alicloud_agent_vend.StsClient")`` (mirrors
``test_tencent_agent_vend.py``'s pattern of patching on the module under
test's own bound reference).

``ALICLOUD_ACCESS_KEY_ID``/``ALICLOUD_ACCESS_KEY_SECRET`` are already set by
``tests/conftest.py`` for every test in this suite, so no extra credential
fixture is needed here.
"""

import json
import logging
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest
from Tea.exceptions import TeaException

from src.core.agent_facts import sha256_hex
from src.core.errors import VendRefused
from src.services.providers.alicloud_agent_vend import vend_alicloud

ACCOUNT_ID = "9000000010057081"
REQUEST_ID = "agent-req-alicloud-1"

# Distinctive marker baked into the policy body -- proves the policy body
# itself never leaks into a log line.
_POLICY_BODY_MARKER = "oss:GetObjectDoNotLogThisActionMarker9f3a"

VALID_RAM_POLICY = json.dumps(
    {"Version": "1", "Statement": [{"Sid": "s1", "Effect": "Allow", "Action": _POLICY_BODY_MARKER, "Resource": "*"}]}
)
VALID_RAM_POLICY_SHA256 = sha256_hex(VALID_RAM_POLICY)


def _fake_sts_response(
    access_key_id="AKFAKE", access_key_secret="FAKESECRETDONOTLOG", security_token="FAKETOKENDONOTLOG"
):
    response = MagicMock()
    credentials = MagicMock()
    credentials.access_key_id = access_key_id
    credentials.access_key_secret = access_key_secret
    credentials.security_token = security_token
    credentials.expiration = (datetime.now(UTC) + timedelta(seconds=1800)).isoformat()
    response.body.credentials = credentials
    return response


def _call(**overrides):
    kwargs = {
        "account_id": ACCOUNT_ID,
        "policy_json": VALID_RAM_POLICY,
        "policy_sha256": VALID_RAM_POLICY_SHA256,
        "duration_seconds": 1800,
        "request_id": REQUEST_ID,
        "requester_ref": "ref123",
    }
    kwargs.update(overrides)
    return vend_alicloud(**kwargs)


# --------------------------------------------------------------------------
# Refuse-before-client: every check must fire before any SDK client is built.
# --------------------------------------------------------------------------


class TestRefuseBeforeClient:
    def _assert_never_touched_client(self, fake_client_cls):
        fake_client_cls.assert_not_called()

    def test_empty_policy_json(self):
        with (
            patch("src.services.providers.alicloud_agent_vend.StsClient") as fake_cls,
            pytest.raises(VendRefused) as exc,
        ):
            _call(policy_json="")
        assert exc.value.code == "policy_missing_or_empty"
        self._assert_never_touched_client(fake_cls)

    def test_none_policy_json(self):
        with (
            patch("src.services.providers.alicloud_agent_vend.StsClient") as fake_cls,
            pytest.raises(VendRefused) as exc,
        ):
            _call(policy_json=None)
        assert exc.value.code == "policy_missing_or_empty"
        self._assert_never_touched_client(fake_cls)

    def test_non_json_policy(self):
        with (
            patch("src.services.providers.alicloud_agent_vend.StsClient") as fake_cls,
            pytest.raises(VendRefused) as exc,
        ):
            _call(policy_json="not json at all")
        assert exc.value.code == "policy_missing_or_empty"
        self._assert_never_touched_client(fake_cls)

    def test_json_but_not_a_dict(self):
        bad = json.dumps([1, 2, 3])
        with (
            patch("src.services.providers.alicloud_agent_vend.StsClient") as fake_cls,
            pytest.raises(VendRefused) as exc,
        ):
            _call(policy_json=bad, policy_sha256=sha256_hex(bad))
        assert exc.value.code == "policy_missing_or_empty"
        self._assert_never_touched_client(fake_cls)

    def test_missing_statement_key(self):
        bad = json.dumps({"Version": "1"})
        with (
            patch("src.services.providers.alicloud_agent_vend.StsClient") as fake_cls,
            pytest.raises(VendRefused) as exc,
        ):
            _call(policy_json=bad, policy_sha256=sha256_hex(bad))
        assert exc.value.code == "policy_missing_or_empty"
        self._assert_never_touched_client(fake_cls)

    def test_empty_statement_list(self):
        bad = json.dumps({"Version": "1", "Statement": []})
        with (
            patch("src.services.providers.alicloud_agent_vend.StsClient") as fake_cls,
            pytest.raises(VendRefused) as exc,
        ):
            _call(policy_json=bad, policy_sha256=sha256_hex(bad))
        assert exc.value.code == "policy_missing_or_empty"
        self._assert_never_touched_client(fake_cls)

    def test_digest_mismatch(self):
        with (
            patch("src.services.providers.alicloud_agent_vend.StsClient") as fake_cls,
            pytest.raises(VendRefused) as exc,
        ):
            _call(policy_sha256="0" * 64)
        assert exc.value.code == "policy_missing_or_empty"
        self._assert_never_touched_client(fake_cls)

    def test_digest_missing(self):
        with (
            patch("src.services.providers.alicloud_agent_vend.StsClient") as fake_cls,
            pytest.raises(VendRefused) as exc,
        ):
            _call(policy_sha256=None)
        assert exc.value.code == "policy_missing_or_empty"
        self._assert_never_touched_client(fake_cls)


# --------------------------------------------------------------------------
# STS call shape: RoleArn, policy passed inline (never encoded), session name.
# --------------------------------------------------------------------------


class TestStsCallShape:
    def test_call_shape_policy_passed_inline(self):
        """duration_seconds=1234 is BELOW the 3600s cap -- passes through
        unclamped, distinct from test_duration_capped_at_ram_maximum below,
        which exercises the clamp itself with a value above it."""
        fake_client = MagicMock()
        fake_client.assume_role.return_value = _fake_sts_response()
        with patch(
            "src.services.providers.alicloud_agent_vend.StsClient",
            return_value=fake_client,
        ) as fake_cls:
            _call(duration_seconds=1234)

        fake_cls.assert_called_once()
        request = fake_client.assume_role.call_args[0][0]
        assert request.role_arn == f"acs:ram::{ACCOUNT_ID}:role/cab-agent-vendor"
        assert request.role_session_name == f"cab-{REQUEST_ID}"
        assert request.duration_seconds == 1234
        # RAM takes Policy INLINE, unencoded -- never url-quoted like Tencent.
        assert request.policy == VALID_RAM_POLICY

    def test_duration_capped_at_ram_maximum(self):
        """3600 is this role's own provisioned MaxSessionDuration
        (scripts/provision_alicloud_agent_role.py's max_session_duration=
        3600, mirrored here as _RAM_MAX_DURATION_SECONDS); a caller-supplied
        duration above it (should never happen given the shared 3600/1800
        caps in src.core.vending, but defense in depth, mirroring Tencent's
        own test_duration_capped_at_cam_maximum) is capped, not passed
        through raw."""
        fake_client = MagicMock()
        fake_client.assume_role.return_value = _fake_sts_response()
        with patch("src.services.providers.alicloud_agent_vend.StsClient", return_value=fake_client):
            _call(duration_seconds=99999)
        request = fake_client.assume_role.call_args[0][0]
        assert request.duration_seconds == 3600

    def test_session_name_truncated_to_64_chars(self):
        fake_client = MagicMock()
        fake_client.assume_role.return_value = _fake_sts_response()
        long_request_id = "r" * 200
        with patch("src.services.providers.alicloud_agent_vend.StsClient", return_value=fake_client):
            _call(request_id=long_request_id)
        request = fake_client.assume_role.call_args[0][0]
        assert len(request.role_session_name) == 64

    def test_sts_client_configured_with_credentials_and_endpoint(self):
        fake_client = MagicMock()
        fake_client.assume_role.return_value = _fake_sts_response()
        with patch("src.services.providers.alicloud_agent_vend.StsClient", return_value=fake_client) as fake_cls:
            _call()
        config = fake_cls.call_args[0][0]
        assert config.endpoint == "sts.aliyuncs.com"
        assert config.access_key_id == "test-alicloud-key-id"
        assert config.access_key_secret == "test-alicloud-key-secret"


# --------------------------------------------------------------------------
# Error mapping: SDK exceptions never leak; always provider_sts_failure.
# --------------------------------------------------------------------------


class TestErrorMapping:
    def test_tea_exception_maps_to_provider_sts_failure_no_raw_text(self):
        fake_client = MagicMock()
        fake_client.assume_role.side_effect = TeaException(
            {"code": "EntityNotExist.Role", "message": "role cab-agent-vendor not found in account 9000000010057081"},
        )
        with (
            patch("src.services.providers.alicloud_agent_vend.StsClient", return_value=fake_client),
            pytest.raises(VendRefused) as exc,
        ):
            _call()
        assert exc.value.code == "provider_sts_failure"
        assert "9000000010057081" not in exc.value.message
        assert "not found" not in exc.value.message

    def test_unexpected_exception_also_maps_to_provider_sts_failure(self):
        fake_client = MagicMock()
        fake_client.assume_role.side_effect = RuntimeError("connection reset unexpectedly")
        with (
            patch("src.services.providers.alicloud_agent_vend.StsClient", return_value=fake_client),
            pytest.raises(VendRefused) as exc,
        ):
            _call()
        assert exc.value.code == "provider_sts_failure"
        assert "connection reset" not in exc.value.message

    def test_error_logging_never_includes_exception_text(self, caplog):
        fake_client = MagicMock()
        fake_client.assume_role.side_effect = TeaException(
            {"code": "InvalidAccessKeyId.NotFound", "message": "access key SecretDoNotLogThisValue123 is invalid"},
        )
        with (
            caplog.at_level(logging.ERROR),
            patch("src.services.providers.alicloud_agent_vend.StsClient", return_value=fake_client),
            pytest.raises(VendRefused),
        ):
            _call()
        combined = "\n".join(r.getMessage() for r in caplog.records)
        assert "SecretDoNotLogThisValue123" not in combined
        assert "invalid" not in combined


# --------------------------------------------------------------------------
# Success path: credential shape + env_export lines.
# --------------------------------------------------------------------------


class TestSuccessPath:
    def test_returns_expected_shape(self):
        fake_client = MagicMock()
        fake_client.assume_role.return_value = _fake_sts_response(
            access_key_id="AKFAKE01",
            access_key_secret="FAKESECRETVALUE",
            security_token="FAKETOKENVALUE",
        )
        with patch("src.services.providers.alicloud_agent_vend.StsClient", return_value=fake_client):
            result = _call()

        assert result["access_key_id"] == "AKFAKE01"
        assert result["secret_access_key"] == "FAKESECRETVALUE"
        assert result["session_token"] == "FAKETOKENVALUE"
        assert isinstance(result["expiration"], str)
        datetime.fromisoformat(result["expiration"])  # parses cleanly

        assert result["env_export"] == (
            "export ALIBABA_CLOUD_ACCESS_KEY_ID=AKFAKE01\n"
            "export ALIBABA_CLOUD_ACCESS_KEY_SECRET=FAKESECRETVALUE\n"
            "export ALIBABA_CLOUD_SECURITY_TOKEN=FAKETOKENVALUE"
        )

    def test_no_forbidden_text_in_logs_on_success(self, caplog):
        fake_client = MagicMock()
        fake_client.assume_role.return_value = _fake_sts_response(
            access_key_id="AKFAKE02",
            access_key_secret="SuperSecretDoNotLog",
            security_token="SuperTokenDoNotLog",
        )
        with (
            caplog.at_level(logging.INFO),
            patch("src.services.providers.alicloud_agent_vend.StsClient", return_value=fake_client),
        ):
            _call()
        combined = "\n".join(r.getMessage() for r in caplog.records).lower()
        assert "supersecretdonotlog" not in combined
        assert "supertokendonotlog" not in combined
        assert _POLICY_BODY_MARKER.lower() not in combined
