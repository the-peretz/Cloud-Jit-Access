"""The SIGN_VERIFY KMS keys that sign trust assertions and execution authorizations cannot be replaced by a plan.

Retained versions sign with the key id in their own environment and verifiers use a single key id (only main
resolves the alias). A replaced key splits signer and verifier for every retained version, so each key carries
``prevent_destroy``. The guard fails the
plan instead of letting a replace through.
"""

import re

import pytest

from tests.terraform._hcl import all_tf_text, block, no_comments, tf_text

KEYS = [
    ("trusted_authority.tf", "slack_assertion"),
    ("trusted_authority.tf", "web_assertion"),
    ("github_jit.tf", "github_authorization"),
]


@pytest.mark.parametrize("filename,name", KEYS)
def test_signing_key_cannot_be_replaced_without_removing_a_guard(filename, name):
    body = block(no_comments(tf_text(filename)), "aws_kms_key", name)
    assert re.search(r"lifecycle\s*\{[^}]*prevent_destroy\s*=\s*true", body)


def test_every_sign_verify_key_is_guarded():
    found = set()
    for filename, text in all_tf_text().items():
        clean = no_comments(text)
        for match in re.finditer(r'resource\s+"aws_kms_key"\s+"([^"]+)"\s*\{', clean):
            name = match.group(1)
            body = block(clean, "aws_kms_key", name)
            if re.search(r'key_usage\s*=\s*"SIGN_VERIFY"', body):
                found.add((filename, name))
    assert found == set(KEYS)
