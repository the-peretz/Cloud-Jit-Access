import ast
import hashlib
import hmac
import json
import pathlib

import pytest

from src.security import modal_metadata
from src.security.modal_metadata import (
    MetadataRejected,
    VerifiedMetadata,
    derive_metadata_key,
    mint_metadata,
    verify_metadata,
)

KEY = derive_metadata_key("s3cret")
SUBJECT = {"github_user_id": "583231", "github_login": "dana"}
IAT = 1_000_000


def _mint(**kw):
    args = dict(
        key=KEY,
        organization_id="O_1",
        shown_subject=SUBJECT,
        actor_id="U1",
        view_id="V1",
        issued_at=IAT,
    )
    args.update(kw)
    return mint_metadata(**args)


def _verify(metadata, *, now=IAT + 10, actor="U1", view="V1", key=KEY):
    return verify_metadata(metadata, key=key, actor_id=actor, view_id=view, now_epoch=now)


def _reason(metadata, **kw):
    with pytest.raises(MetadataRejected) as exc:
        _verify(metadata, **kw)
    return exc.value.reason


def test_a_minted_blob_verifies_for_the_same_actor_and_view():
    v = _verify(_mint(), now=IAT + 10)
    assert isinstance(v, VerifiedMetadata)
    assert v.shown_subject == SUBJECT
    assert v.organization_id == "O_1"
    assert v.issued_at == IAT


def test_the_minted_metadata_has_exactly_the_spec_keys():
    minted = _mint()
    assert set(minted) == {
        "cloud_provider",
        "organization_id",
        "shown_subject",
        "issued_at",
        "mac",
    }
    assert minted["cloud_provider"] == "github"


@pytest.mark.parametrize("field,value", [("actor_id", "U2"), ("view_id", "V2")])
def test_a_blob_is_bound_to_its_actor_and_view(field, value):
    verify_args = {"actor_id": "actor", "view_id": "view"}
    assert _reason(_mint(), **{verify_args[field]: value}) == "bad_mac"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda m: m.update(organization_id="O_2"),
        lambda m: m.update(shown_subject={"github_user_id": "1", "github_login": "dana"}),
        lambda m: m.update(shown_subject={"github_user_id": "583231", "github_login": "eve"}),
        lambda m: m.update(issued_at=IAT + 1),
        lambda m: m.update(mac="0" * 64),
        lambda m: m.update(mac=m["mac"].upper()),
    ],
)
def test_a_tampered_subject_or_org_is_bad_mac(mutate):
    metadata = _mint()
    mutate(metadata)
    assert _reason(metadata) == "bad_mac"


def test_a_blob_minted_under_another_key_is_bad_mac():
    other = derive_metadata_key("another")
    assert _reason(_mint(key=other)) == "bad_mac"


def test_a_non_ascii_mac_is_bad_mac_not_a_crash():
    metadata = _mint()
    metadata["mac"] = "é" * 64
    assert _reason(metadata) == "bad_mac"


def test_a_lone_surrogate_mac_is_bad_mac_not_a_crash():
    # "\ud800" cannot be UTF-8 encoded: the errors="replace" branch must absorb it.
    metadata = _mint()
    metadata["mac"] = "\ud800" * 64
    assert _reason(metadata) == "bad_mac"


# Computed once, independently of src/, from the literal canonical JSON below. A change to
# the separators, sort_keys, field names or version breaks every modal in flight across a
# deploy, so it must fail here rather than in production.
KNOWN_ANSWER_MAC = "521dc49e16ea224e0412b3eb47bdad377a3ee122fd1789e020386a875e97cb35"


def test_the_mac_has_a_known_answer_for_fixed_inputs():
    key = derive_metadata_key("s3cret")
    assert key == hmac.new(b"s3cret", b"cloud-access/github-modal-metadata/v1", hashlib.sha256).digest()
    minted = mint_metadata(
        key=key,
        organization_id="O_1",
        shown_subject={"github_user_id": "583231", "github_login": "dana"},
        actor_id="U1",
        view_id="V1",
        issued_at=1_000_000,
    )
    assert minted["mac"] == KNOWN_ANSWER_MAC

    # The encoding, documented: sorted keys, compact separators, version 1.
    canonical = json.dumps(
        {
            "v": 1,
            "org": "O_1",
            "subject": {"github_user_id": "583231", "github_login": "dana"},
            "actor": "U1",
            "view": "V1",
            "iat": 1_000_000,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    assert canonical == (
        '{"actor":"U1","iat":1000000,"org":"O_1",'
        '"subject":{"github_login":"dana","github_user_id":"583231"},"v":1,"view":"V1"}'
    )
    assert hmac.new(key, canonical.encode(), hashlib.sha256).hexdigest() == KNOWN_ANSWER_MAC


@pytest.mark.parametrize("drop", ["mac", "issued_at", "shown_subject", "organization_id"])
def test_old_code_metadata_is_missing(drop):
    metadata = _mint()
    del metadata[drop]
    assert _reason(metadata) == "missing"


def test_none_and_legacy_metadata_are_missing():
    assert _reason(None) == "missing"
    assert _reason({"cloud_provider": "github", "organization_id": "O"}) == "missing"


@pytest.mark.parametrize(
    "field,value",
    [
        ("mac", 123),
        ("issued_at", "1000000"),
        ("issued_at", 1_000_000.0),
        ("issued_at", True),
        ("shown_subject", ["583231", "dana"]),
        ("shown_subject", {"github_user_id": "583231"}),
        ("shown_subject", {"github_login": "dana"}),
        ("organization_id", 7),
    ],
)
def test_wrongly_typed_containers_are_missing(field, value):
    metadata = _mint()
    metadata[field] = value
    assert _reason(metadata) == "missing"


def test_a_non_mapping_is_missing():
    assert _reason("not-a-dict") == "missing"


def test_missing_wins_over_bad_mac_and_bad_mac_wins_over_expired():
    metadata = _mint()
    del metadata["mac"]
    assert _reason(metadata, now=IAT + 10**6, actor="U2") == "missing"
    assert _reason(_mint(), now=IAT + 10**6, actor="U2") == "bad_mac"
    assert _reason(_mint(), now=IAT + 10**6) == "expired"


def test_expiry_is_sixty_minutes():
    assert _verify(_mint(), now=IAT + 3600).issued_at == IAT
    assert _reason(_mint(), now=IAT + 3601) == "expired"


def test_future_skew_is_sixty_seconds():
    assert _verify(_mint(), now=IAT - 60).issued_at == IAT
    assert _reason(_mint(), now=IAT - 61) == "expired"


def test_mac_is_independent_of_metadata_key_order():
    minted = _mint()
    reordered = dict(reversed(list(minted.items())))
    reordered["shown_subject"] = dict(reversed(list(minted["shown_subject"].items())))
    assert list(reordered) != list(minted)
    assert _verify(reordered).shown_subject == SUBJECT


def test_a_subject_value_differing_only_in_json_type_is_not_type_rejected():
    # Container checks only; value comparison belongs to the caller.
    metadata = _mint(shown_subject={"github_user_id": 583231, "github_login": "dana"})
    assert _verify(metadata).shown_subject["github_user_id"] == 583231
    swapped = dict(metadata, shown_subject=dict(SUBJECT))
    assert _reason(swapped) == "bad_mac"


def test_the_key_is_domain_separated():
    assert derive_metadata_key("s3cret") != hmac.new(b"s3cret", b"", "sha256").digest()
    assert (
        derive_metadata_key("s3cret")
        == hmac.new(b"s3cret", b"cloud-access/github-modal-metadata/v1", "sha256").digest()
    )


def test_the_minted_mac_is_hex_hmac_sha256():
    mac = _mint()["mac"]
    assert len(mac) == hashlib.sha256().digest_size * 2
    int(mac, 16)


def test_compare_digest_is_called_exactly_once():
    source = pathlib.Path(modal_metadata.__file__).read_text()
    assert source.count("hmac.compare_digest(") == 1


def test_the_module_imports_only_the_standard_library():
    tree = ast.parse(pathlib.Path(modal_metadata.__file__).read_text())
    allowed = {"hmac", "hashlib", "json", "dataclasses", "typing", "collections", "__future__"}
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            imported.add((node.module or "").split(".")[0])
    assert imported, "expected at least one import"
    assert imported <= allowed, imported - allowed


# -- the team form's kind -----------------------------------------------------


def test_metadata_without_a_kind_is_what_an_earlier_release_minted():
    """A golden MAC from before ``target_kind``: a form opened then still verifies."""
    minted = _mint()
    assert minted["mac"] == "521dc49e16ea224e0412b3eb47bdad377a3ee122fd1789e020386a875e97cb35"
    assert "target_kind" not in minted
    assert _mint(target_kind="repository") == minted
    assert _verify(minted).target_kind == "repository"


def test_team_metadata_carries_and_binds_its_kind():
    minted = _mint(target_kind="team")

    assert minted["target_kind"] == "team"
    assert minted["mac"] != _mint()["mac"]
    assert _verify(minted).target_kind == "team"


def test_a_kind_added_to_signed_metadata_is_rejected():
    assert _reason({**_mint(), "target_kind": "team"}) == "bad_mac"


def test_a_kind_removed_from_signed_metadata_is_rejected():
    minted = _mint(target_kind="team")
    del minted["target_kind"]

    assert _reason(minted) == "bad_mac"


@pytest.mark.parametrize("value", ["repository", "Team", "", None, 1])
def test_any_other_kind_value_is_rejected(value):
    assert _reason({**_mint(), "target_kind": value}) == "missing"
