"""Tests for src/services/providers/tencent_agent_vend.py -- the Tencent CAM
dispatch target for src.core.vending's guard chain.

The SDK's ``StsClient`` is stubbed via
``patch("src.services.providers.tencent_agent_vend.sts_client.StsClient")``
(mirrors ``tests/core/test_vending.py``'s pattern of patching on the module
under test's own bound reference).

``TENCENTCLOUD_SECRET_ID``/``TENCENTCLOUD_SECRET_KEY`` are already set by
``tests/conftest.py`` for every test in this suite, so no extra credential
fixture is needed here.
"""

import json
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch
from urllib.parse import quote, unquote

import pytest
from tencentcloud.common.exception.tencent_cloud_sdk_exception import TencentCloudSDKException

from src.core.agent_facts import sha256_hex
from src.core.errors import VendRefused
from src.services.providers.tencent_agent_vend import vend_tencent

ACCOUNT_ID = "900000001004"
REQUEST_ID = "agent-req-tencent-1"

# Distinctive marker baked into the policy body -- proves the policy body
# itself never leaks into a log line.
_POLICY_BODY_MARKER = "cos:GetObjectDoNotLogThisActionMarker9f3a"

VALID_CAM_POLICY = json.dumps(
    {"version": "2.0", "statement": [{"sid": "s1", "effect": "allow", "action": _POLICY_BODY_MARKER, "resource": "*"}]}
)
VALID_CAM_POLICY_SHA256 = sha256_hex(VALID_CAM_POLICY)


def _fake_sts_response(secret_id="AKID-FAKE", secret_key="FAKESECRETDONOTLOG", token="FAKETOKENDONOTLOG"):
    response = MagicMock()
    credentials = MagicMock()
    credentials.TmpSecretId = secret_id
    credentials.TmpSecretKey = secret_key
    credentials.Token = token
    response.Credentials = credentials
    response.Expiration = (datetime.now(UTC) + timedelta(seconds=1800)).isoformat()
    return response


def _call(**overrides):
    kwargs = {
        "account_id": ACCOUNT_ID,
        "policy_json": VALID_CAM_POLICY,
        "policy_sha256": VALID_CAM_POLICY_SHA256,
        "duration_seconds": 1800,
        "request_id": REQUEST_ID,
        "requester_ref": "ref123",
    }
    kwargs.update(overrides)
    return vend_tencent(**kwargs)


# --------------------------------------------------------------------------
# Refuse-before-client: every check must fire before any SDK client is built.
# --------------------------------------------------------------------------


class TestRefuseBeforeClient:
    def _assert_never_touched_client(self, fake_client_cls):
        fake_client_cls.assert_not_called()

    def test_empty_policy_json(self):
        with (
            patch("src.services.providers.tencent_agent_vend.sts_client.StsClient") as fake_cls,
            pytest.raises(VendRefused) as exc,
        ):
            _call(policy_json="")
        assert exc.value.code == "policy_missing_or_empty"
        self._assert_never_touched_client(fake_cls)

    def test_none_policy_json(self):
        with (
            patch("src.services.providers.tencent_agent_vend.sts_client.StsClient") as fake_cls,
            pytest.raises(VendRefused) as exc,
        ):
            _call(policy_json=None)
        assert exc.value.code == "policy_missing_or_empty"
        self._assert_never_touched_client(fake_cls)

    def test_non_json_policy(self):
        with (
            patch("src.services.providers.tencent_agent_vend.sts_client.StsClient") as fake_cls,
            pytest.raises(VendRefused) as exc,
        ):
            _call(policy_json="not json at all")
        assert exc.value.code == "policy_missing_or_empty"
        self._assert_never_touched_client(fake_cls)

    def test_json_but_not_a_dict(self):
        with (
            patch("src.services.providers.tencent_agent_vend.sts_client.StsClient") as fake_cls,
            pytest.raises(VendRefused) as exc,
        ):
            _call(policy_json=json.dumps([1, 2, 3]), policy_sha256=sha256_hex(json.dumps([1, 2, 3])))
        assert exc.value.code == "policy_missing_or_empty"
        self._assert_never_touched_client(fake_cls)

    def test_missing_lowercase_statement_key(self):
        """CAM policies use lowercase 'statement' -- an AWS-cased 'Statement'
        (even with a valid list) must NOT satisfy this check."""
        bad = json.dumps({"version": "2.0", "Statement": [{"effect": "allow"}]})
        with (
            patch("src.services.providers.tencent_agent_vend.sts_client.StsClient") as fake_cls,
            pytest.raises(VendRefused) as exc,
        ):
            _call(policy_json=bad, policy_sha256=sha256_hex(bad))
        assert exc.value.code == "policy_missing_or_empty"
        self._assert_never_touched_client(fake_cls)

    def test_empty_statement_list(self):
        bad = json.dumps({"version": "2.0", "statement": []})
        with (
            patch("src.services.providers.tencent_agent_vend.sts_client.StsClient") as fake_cls,
            pytest.raises(VendRefused) as exc,
        ):
            _call(policy_json=bad, policy_sha256=sha256_hex(bad))
        assert exc.value.code == "policy_missing_or_empty"
        self._assert_never_touched_client(fake_cls)

    def test_digest_mismatch(self):
        with (
            patch("src.services.providers.tencent_agent_vend.sts_client.StsClient") as fake_cls,
            pytest.raises(VendRefused) as exc,
        ):
            _call(policy_sha256="0" * 64)
        assert exc.value.code == "policy_missing_or_empty"
        self._assert_never_touched_client(fake_cls)

    def test_digest_missing(self):
        with (
            patch("src.services.providers.tencent_agent_vend.sts_client.StsClient") as fake_cls,
            pytest.raises(VendRefused) as exc,
        ):
            _call(policy_sha256=None)
        assert exc.value.code == "policy_missing_or_empty"
        self._assert_never_touched_client(fake_cls)


# --------------------------------------------------------------------------
# STS call shape: RoleArn, URL-encoded Policy, session name, tags.
# --------------------------------------------------------------------------


class TestStsCallShape:
    def test_call_shape_and_url_encoding(self):
        fake_client = MagicMock()
        fake_client.AssumeRole.return_value = _fake_sts_response()
        with patch(
            "src.services.providers.tencent_agent_vend.sts_client.StsClient",
            return_value=fake_client,
        ) as fake_cls:
            _call(duration_seconds=1234, requester_ref="myref")

        fake_cls.assert_called_once()
        request = fake_client.AssumeRole.call_args[0][0]
        assert request.RoleArn == f"qcs::cam::uin/{ACCOUNT_ID}:roleName/cab-agent-vendor"
        assert request.RoleSessionName == f"cab-{REQUEST_ID}"
        assert request.DurationSeconds == 1234
        # Policy MUST be URL-encoded -- the SDK does not do this itself.
        assert request.Policy == quote(VALID_CAM_POLICY)
        assert unquote(request.Policy) == VALID_CAM_POLICY
        tag_pairs = {tag.Key: tag.Value for tag in request.Tags}
        assert tag_pairs["requester_ref"] == "myref"
        assert tag_pairs["request_id"] == REQUEST_ID
        assert tag_pairs["agent"] == "true"

    def test_session_name_truncated_to_64_chars(self):
        fake_client = MagicMock()
        fake_client.AssumeRole.return_value = _fake_sts_response()
        long_request_id = "r" * 200
        with patch("src.services.providers.tencent_agent_vend.sts_client.StsClient", return_value=fake_client):
            _call(request_id=long_request_id)
        request = fake_client.AssumeRole.call_args[0][0]
        assert len(request.RoleSessionName) == 64

    def test_duration_capped_at_cam_maximum(self):
        """43200 is CAM's own documented AssumeRole ceiling; a caller-
        supplied duration above it (should never happen given the shared
        3600/1800 caps in src.core.vending, but defense in depth) is
        capped, not passed through raw."""
        fake_client = MagicMock()
        fake_client.AssumeRole.return_value = _fake_sts_response()
        with patch("src.services.providers.tencent_agent_vend.sts_client.StsClient", return_value=fake_client):
            _call(duration_seconds=99999)
        request = fake_client.AssumeRole.call_args[0][0]
        assert request.DurationSeconds == 43200

    def test_source_identity_never_set_from_requester_ref(self):
        """Tencent SourceIdentity is documented as a real caller UIN -- the
        opaque requester_ref hash must never be smuggled in there."""
        fake_client = MagicMock()
        fake_client.AssumeRole.return_value = _fake_sts_response()
        with patch("src.services.providers.tencent_agent_vend.sts_client.StsClient", return_value=fake_client):
            _call(requester_ref="opaquehash123")
        request = fake_client.AssumeRole.call_args[0][0]
        assert request.SourceIdentity is None


# --------------------------------------------------------------------------
# Error mapping: SDK exceptions never leak; always provider_sts_failure.
# --------------------------------------------------------------------------


class TestErrorMapping:
    def test_sdk_exception_maps_to_provider_sts_failure_no_raw_text(self):
        fake_client = MagicMock()
        fake_client.AssumeRole.side_effect = TencentCloudSDKException(
            "FailedOperation.RoleNotExist",
            "role cab-agent-vendor not found in uin 900000001004",
        )
        with (
            patch("src.services.providers.tencent_agent_vend.sts_client.StsClient", return_value=fake_client),
            pytest.raises(VendRefused) as exc,
        ):
            _call()
        assert exc.value.code == "provider_sts_failure"
        assert "900000001004" not in exc.value.message
        assert "not found" not in exc.value.message

    def test_unexpected_exception_also_maps_to_provider_sts_failure(self):
        fake_client = MagicMock()
        fake_client.AssumeRole.side_effect = RuntimeError("connection reset unexpectedly")
        with (
            patch("src.services.providers.tencent_agent_vend.sts_client.StsClient", return_value=fake_client),
            pytest.raises(VendRefused) as exc,
        ):
            _call()
        assert exc.value.code == "provider_sts_failure"
        assert "connection reset" not in exc.value.message

    def test_error_logging_never_includes_exception_text(self, caplog):
        import logging

        fake_client = MagicMock()
        fake_client.AssumeRole.side_effect = TencentCloudSDKException(
            "AuthFailure",
            "secret id SecretDoNotLogThisValue123 is invalid",
        )
        with (
            caplog.at_level(logging.ERROR),
            patch("src.services.providers.tencent_agent_vend.sts_client.StsClient", return_value=fake_client),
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
        fake_client.AssumeRole.return_value = _fake_sts_response(
            secret_id="AKIDFAKE01",
            secret_key="FAKESECRETVALUE",
            token="FAKETOKENVALUE",
        )
        with patch("src.services.providers.tencent_agent_vend.sts_client.StsClient", return_value=fake_client):
            result = _call()

        assert result["access_key_id"] == "AKIDFAKE01"
        assert result["secret_access_key"] == "FAKESECRETVALUE"
        assert result["session_token"] == "FAKETOKENVALUE"
        assert isinstance(result["expiration"], str)
        datetime.fromisoformat(result["expiration"])  # parses cleanly

        assert result["env_export"] == (
            "export TENCENTCLOUD_SECRET_ID=AKIDFAKE01\n"
            "export TENCENTCLOUD_SECRET_KEY=FAKESECRETVALUE\n"
            "export TENCENTCLOUD_TOKEN=FAKETOKENVALUE"
        )

    def test_no_forbidden_text_in_logs_on_success(self, caplog):
        import logging

        fake_client = MagicMock()
        fake_client.AssumeRole.return_value = _fake_sts_response(
            secret_id="AKIDFAKE02",
            secret_key="SuperSecretDoNotLog",
            token="SuperTokenDoNotLog",
        )
        with (
            caplog.at_level(logging.INFO),
            patch("src.services.providers.tencent_agent_vend.sts_client.StsClient", return_value=fake_client),
        ):
            _call()
        combined = "\n".join(r.getMessage() for r in caplog.records).lower()
        assert "supersecretdonotlog" not in combined
        assert "supertokendonotlog" not in combined
        assert _POLICY_BODY_MARKER.lower() not in combined
