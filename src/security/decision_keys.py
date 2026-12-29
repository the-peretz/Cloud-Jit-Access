"""Replay/claim key and evidence id for the authority decision path.

Stdlib-only leaf so ``src.github_jit.authority`` can name them without
importing ``decision_dispatch`` (which imports authority back).
"""

#: The replay/claim key. Action-agnostic: one DECISION per intent, ever.
DECISION_KEY_PREFIX = "DECISION#"

#: The evidence row's id under that intent, matching the key's granularity.
DECISION_EVIDENCE_ID = "decision"


def decision_replay_key(intent_id: str) -> str:
    return f"{DECISION_KEY_PREFIX}{intent_id}"
