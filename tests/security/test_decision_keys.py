from src.security import decision_dispatch, decision_keys


def test_keys_are_reexported_unchanged():
    assert decision_dispatch.DECISION_KEY_PREFIX is decision_keys.DECISION_KEY_PREFIX
    assert decision_dispatch.DECISION_EVIDENCE_ID is decision_keys.DECISION_EVIDENCE_ID
    assert decision_dispatch.decision_replay_key is decision_keys.decision_replay_key
    assert decision_keys.DECISION_KEY_PREFIX == "DECISION#"
    assert decision_keys.DECISION_EVIDENCE_ID == "decision"
    assert decision_keys.decision_replay_key("i-1") == "DECISION#i-1"
