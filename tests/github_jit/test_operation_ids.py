from src.github_jit import operation_ids, revoke


def test_revoke_nonce_is_reexported_unchanged():
    assert revoke.revoke_operation_nonce is operation_ids.revoke_operation_nonce
    assert operation_ids.revoke_operation_nonce("g1") == "revoke-g1"
