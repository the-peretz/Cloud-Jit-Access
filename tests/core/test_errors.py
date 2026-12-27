class TestCoreErrors:
    def test_hierarchy_and_codes(self):
        from src.core import errors

        for cls, code in [
            (errors.NotFound, "not_found"),
            (errors.NotAuthorized, "not_authorized"),
            (errors.InvalidState, "invalid_state"),
            (errors.PolicyViolation, "policy_violation"),
            (errors.IdempotencyConflict, "idempotency_conflict"),
            (errors.Transient, "transient"),
        ]:
            assert issubclass(cls, errors.CoreError)
            assert cls.code == code

    def test_invalid_state_carries_current_status(self):
        from src.core.errors import InvalidState

        err = InvalidState("cannot approve", current_status="denied")
        assert err.current_status == "denied"
        assert "cannot approve" in str(err)

    def test_transient_requires_reason_code(self):
        from src.core.errors import Transient

        err = Transient("email lookup failed", reason_code="profile_email_unavailable")
        assert err.reason_code == "profile_email_unavailable"
