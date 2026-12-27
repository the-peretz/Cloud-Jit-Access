"""``source_for`` classifies a request's origin by CREDENTIAL, not protocol,
and the agent-context refusal at the POST /v1/requests write path.

Route module under test: ``src.api.routers.write_requests``. Mirrors the
fixture/idioms of ``tests/api/test_write_requests.py`` (``make_client``,
``core_create``, ``real_audit``, the autouse ``slack_client`` stub, and
``BODY``).

Background (see that defect's own writeup): the old ``source_for`` branched
on ``actor_type == "api_key"`` alone, collapsing every OAuth caller --
first-party console user, non-first-party MCP/DCR client, and even an
agent-context token -- onto ``"web"``, which is auto-approve eligible. A
non-first-party OAuth client is an MCP/DCR client in every way that matters
to the approval ladder, so it must inherit the MCP manual-approval floor
(``source == "mcp"``) even though it is calling REST directly rather than
through the MCP tool surface. An agent-context token must never reach this
route at all -- agents have their own path
(``request_agent_access`` -> ``core.requests.create_agent_request``) -- so it
is refused before ``source_for`` is ever called.
"""

from unittest.mock import MagicMock, patch

import pytest

BODY = {
    "provider": "aws",
    "account_id": "123456789012",
    "role": "ReadOnly",
    "justification": "debugging a prod incident",
}


def _access_request(**overrides):
    defaults = {
        "request_id": "r-1",
        "status": "pending",
        "source": "web",
        "user_email": "alexm@acme.example",
        "cloud_provider": "aws",
        "permission": "ReadOnly",
    }
    defaults.update(overrides)
    mock = MagicMock()
    for key, value in defaults.items():
        setattr(mock, key, value)
    return mock


@pytest.fixture
def core_create():
    with patch("src.api.routers.write_requests.create_request") as mock:
        mock.return_value = _access_request()
        yield mock


@pytest.fixture
def real_audit():
    with patch("src.core.audit.put_audit_event") as mock:
        yield mock


@pytest.fixture(autouse=True)
def slack_client():
    with patch("src.api.routers.write_requests.get_slack_client") as mock:
        yield mock


class TestSourceForClassifiesByCredential:
    """Unit-level: exercises ``source_for`` directly against every credential
    shape it must classify, independent of the HTTP layer.
    """

    def test_api_key_is_api(self):
        from src.api.auth import Principal
        from src.api.routers.write_requests import source_for

        principal = Principal(email="bot@acme.example", actor_type="api_key")
        assert source_for(principal) == "api"

    def test_oauth_first_party_is_web(self):
        from src.api.auth import Principal
        from src.api.routers.write_requests import source_for

        principal = Principal(email="alexm@acme.example", actor_type="oauth_user", first_party=True)
        assert source_for(principal) == "web"

    def test_oauth_non_first_party_is_mcp(self):
        """A non-first-party OAuth client (a DCR-registered MCP client calling
        REST directly) must classify as "mcp", NOT "web" -- this is the exact
        defect: it must inherit the MCP manual-approval floor."""
        from src.api.auth import Principal
        from src.api.routers.write_requests import source_for

        principal = Principal(email="mcp-client@acme.example", actor_type="oauth_user", first_party=False)
        assert source_for(principal) == "mcp"


class TestAgentContextIsRefusedAtTheWritePath:
    """An agent-context token must never be able to POST /v1/requests --
    agents have their own path (request_agent_access -> create_agent_request).
    This must be refused before ``source_for`` is ever computed.
    """

    def test_agent_context_principal_is_refused(self, make_client, core_create, real_audit):
        client = make_client(
            email="agent@acme.example",
            is_admin=False,
            actor_type="oauth_user",
            first_party=False,
            agent_context=True,
        )
        response = client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "tok-agent-1"})
        assert response.status_code == 403
        payload = response.json()
        assert payload["code"] == "agent_context_forbidden"
        assert payload["request_id"]
        core_create.assert_not_called()

    def test_first_party_console_principal_is_accepted(self, make_client, core_create, real_audit):
        """No-regression proof: a real console human (first_party=True,
        agent_context=False) must still be able to create a request, and it
        must be classified as "web"."""
        client = make_client(
            email="alexm@acme.example",
            is_admin=False,
            actor_type="oauth_user",
            first_party=True,
            agent_context=False,
        )
        response = client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "tok-console-1"})
        assert response.status_code == 201
        assert core_create.call_args.kwargs["source"] == "web"
