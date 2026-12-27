"""``_resolve_requester_email``'s bounded-submit-path knobs (``attempts``, ``reraise``)."""

from __future__ import annotations

import pytest

from src.services.submission_delivery import SUBMISSION_EMAIL_LOOKUP_ATTEMPTS, _resolve_requester_email


class _Client:
    def __init__(self, *, error: Exception | None = None, email: str | None = "dana@acme.example"):
        self.calls = 0
        self._error = error
        self._email = email

    def users_info(self, *, user):
        self.calls += 1
        if self._error is not None:
            raise self._error
        profile = {"email": self._email} if self._email else {}
        return {"user": {"id": user, "profile": profile}}


def test_resolve_requester_email_attempts_and_reraise():
    # Default: retried in-process, a persistent failure ends as None.
    failing = _Client(error=RuntimeError("slack down"))
    assert _resolve_requester_email(failing, "U1") is None
    assert failing.calls == SUBMISSION_EMAIL_LOOKUP_ATTEMPTS

    # attempts=1: exactly one call.
    one = _Client(error=RuntimeError("slack down"))
    assert _resolve_requester_email(one, "U1", attempts=1) is None
    assert one.calls == 1

    # reraise=True: the failure propagates instead of collapsing into None.
    raising = _Client(error=RuntimeError("slack down"))
    with pytest.raises(RuntimeError, match="slack down"):
        _resolve_requester_email(raising, "U1", attempts=1, reraise=True)
    assert raising.calls == 1

    # A response with no email is still None under reraise: it is not an exception.
    no_email = _Client(email=None)
    assert _resolve_requester_email(no_email, "U1", attempts=1, reraise=True) is None
    assert no_email.calls == 1

    ok = _Client()
    assert _resolve_requester_email(ok, "U1", attempts=1, reraise=True) == "dana@acme.example"
