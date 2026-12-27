'The gateway must call the Slack SDK the way the SDK accepts.'

import inspect
from slack_sdk.web.base_client import BaseClient
from src.security.slack_gateway import SlackGateway


class _Recorder:
    def __init__(self):
        self.calls = []

    def api_call(self, api_method, **kwargs):
        # Mirror the REAL signature: anything the SDK would reject, reject here.
        allowed = set(inspect.signature(BaseClient.api_call).parameters) - {"self", "api_method"}
        bad = set(kwargs) - allowed
        if bad:
            raise TypeError(f"api_call() got an unexpected keyword argument {sorted(bad)[0]!r}")
        self.calls.append((api_method, kwargs))
        return {"ok": True}


def _gateway(rec):
    g = object.__new__(SlackGateway)
    g._slack = rec
    return g


def test_a_read_method_is_sent_as_GET_params_not_kwargs():
    rec = _Recorder()
    _gateway(rec)._invoke("users.info", {"user": "U123"})
    method, kwargs = rec.calls[0]
    assert method == "users.info"
    assert kwargs["params"] == {"user": "U123"}, "the Slack args must ride in params="
    assert kwargs.get("http_verb") == "GET"
    assert "user" not in kwargs, "splatting the arg as a kwarg is what broke production"


def test_a_blocks_method_is_sent_as_a_JSON_BODY():
    """The control. params= would form-encode and corrupt nested blocks, so a
    fix that used params for everything would pass the test above and still
    break every rendered message."""
    rec = _Recorder()
    blocks = [{"type": "section", "text": {"type": "mrkdwn", "text": "hi"}}]
    _gateway(rec)._invoke("chat.postMessage", {"channel": "C1", "blocks": blocks})
    method, kwargs = rec.calls[0]
    assert kwargs["json"]["blocks"] == blocks
    assert "params" not in kwargs
