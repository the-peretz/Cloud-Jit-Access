"""Spec §3.4 size proofs: every scope alone (widest + narrowest selector form),
every supported combination, worst-case ARN lengths — all under the STS 2,048
plaintext limit, now enforced at request time by `compile_session_policy`
itself (`STS_SESSION_POLICY_PLAINTEXT_LIMIT` guard, added in response to this
file's own escalation — see below).

History (2026-08-26): the original version of this file found that the
brief's prescribed remedy ("lower MAX_SCOPES_PER_REQUEST until proofs pass")
could not close two failure modes — a SINGLE scope (s3-read, cloudwatch-read)
compiling over budget at the true 5-entries-x-300-chars selector maximum, and
a REALISTIC (non-adversarial) all-5-scopes combination overflowing once a
cloudwatch-read log-group selector was included (the brief's own
WORST_SELECTORS table had a hole: it omitted cloudwatch-read entirely). Both
trace to `_compile_s3`/`_compile_log_group` splitting each selector entry
across two statements, which no per-entry/per-scope cap can bound.

One proof remains BLOCKED per the ruling's own fallback clause ("if it still
cannot fit, report BLOCKED with the measured numbers instead of weakening
anything") — see `test_realistic_combination_with_cloudwatch_selector` below.
"""

import re
from itertools import combinations

import pytest

from src.core.agent_scope_catalog import (
    MAX_SCOPES_PER_REQUEST,
    MAX_SELECTOR_ENTRIES_PER_SCOPE,
    MAX_SELECTOR_ENTRY_LENGTH,
    PROVIDER_POLICY_LIMITS,
    SCOPES,
    STS_SESSION_POLICY_PLAINTEXT_LIMIT,
    compile_session_policy as _compile_session_policy,
)
from src.core.errors import PolicyViolation

STS_PLAINTEXT_LIMIT = STS_SESSION_POLICY_PLAINTEXT_LIMIT
assert STS_PLAINTEXT_LIMIT == 2048


def compile_session_policy(scopes, selectors):
    family = SCOPES[scopes[0]].provider if scopes else "aws"
    return _compile_session_policy(scopes, selectors, provider=family)


#: This whole file's size proofs predate the Tencent/Alicloud catalog
#: entries and were written against "every scope in SCOPES" -- which, once
#: SCOPES holds more than one provider, would silently start compiling
#: mixed-provider combinations that compile_session_policy now refuses
#: outright (a PolicyViolation these tests would misread as a size failure).
#: AWS_SCOPES restricts every one of those proofs to the catalog's original
#: AWS-only scope set, so every pinned byte count below stays anchored to
#: exactly the input shape it was measured against. See
#: TestProviderSizeProofs below for the equivalent per-provider proofs for
#: tencent/alicloud, run against each provider's OWN limit.
AWS_SCOPES = {sid: definition for sid, definition in SCOPES.items() if definition.provider == "aws"}
assert set(AWS_SCOPES) == {
    "s3-read",
    "s3-object-write",
    "ec2-inventory-core",
    "cloudwatch-read",
    "dynamodb-item-read",
}

WORST_SELECTORS = {
    "s3-read": ["a" * 63 + "/" + "p" * 200],
    "s3-object-write": ["a" * 63 + "/" + "p" * 200],
    "dynamodb-item-read": ["arn:aws:dynamodb:us-east-1:123456789012:table/" + "T" * 200],
}


def _selectors_for(scope_ids):
    sel = {}
    for sid in scope_ids:
        if sid in WORST_SELECTORS:
            sel[sid] = WORST_SELECTORS[sid]
        elif AWS_SCOPES[sid].selector_required:
            raise AssertionError(f"selector_required scope {sid} missing from WORST_SELECTORS")
    return sel or None


_SIZE_FROM_VIOLATION_RE = re.compile(r"compiled session policy is (\d+) bytes")


def _policy_size(scopes, selectors):
    """STS's 2048-byte plaintext limit is measured in bytes (the policy is
    UTF-8 wire content); canonical_json is ensure_ascii=False and none of the
    selector compilers validate non-ASCII content in every field (e.g. the s3
    prefix after '/'), so len() on the str could under-count a real payload.

    compile_session_policy now enforces this same limit itself and raises
    PolicyViolation above budget instead of returning an oversized string.
    For boundary-measurement tests (which need the size of a policy that is,
    by construction, over budget) this parses the byte count back out of the
    guard's own message rather than duplicating the compiler's statement-
    building logic — keeping the measurement anchored to the single
    authoritative size (the one src/ actually computes and enforces)."""
    try:
        policy = compile_session_policy(scopes, selectors)
    except PolicyViolation as exc:
        match = _SIZE_FROM_VIOLATION_RE.search(str(exc))
        if match:
            return int(match.group(1))
        raise
    return len(policy.encode("utf-8"))


def test_every_single_scope_fits_widest_form():
    for sid in AWS_SCOPES:
        size = _policy_size([sid], _selectors_for([sid]))
        assert size <= STS_PLAINTEXT_LIMIT, f"{sid}: {size}"


def test_every_combination_up_to_max_fits():
    for n in range(2, MAX_SCOPES_PER_REQUEST + 1):
        for combo in combinations(sorted(AWS_SCOPES), n):
            size = _policy_size(list(combo), _selectors_for(combo))
            assert size <= STS_PLAINTEXT_LIMIT, f"{combo}: {size}"


# ---------------------------------------------------------------------------
# Controller-mandated extension: true worst case (5 entries x 300 chars) for
# every selector-supporting scope, plus the narrowest form (no selector at
# all, where permitted).
# ---------------------------------------------------------------------------

_S3_BUCKET = "a" * 63
_S3_MAX_ENTRY = _S3_BUCKET + "/" + "p" * (MAX_SELECTOR_ENTRY_LENGTH - len(_S3_BUCKET) - 1)

_DDB_ARN_PREFIX = "arn:aws:dynamodb:us-east-1:123456789012:table/"
_DDB_MAX_ENTRY = _DDB_ARN_PREFIX + "T" * (MAX_SELECTOR_ENTRY_LENGTH - len(_DDB_ARN_PREFIX))

_LOG_GROUP_ARN_PREFIX = "arn:aws:logs:us-east-1:123456789012:log-group:"
_LOG_GROUP_MAX_ENTRY = _LOG_GROUP_ARN_PREFIX + "L" * (MAX_SELECTOR_ENTRY_LENGTH - len(_LOG_GROUP_ARN_PREFIX))

assert len(_S3_MAX_ENTRY) == MAX_SELECTOR_ENTRY_LENGTH
assert len(_DDB_MAX_ENTRY) == MAX_SELECTOR_ENTRY_LENGTH
assert len(_LOG_GROUP_MAX_ENTRY) == MAX_SELECTOR_ENTRY_LENGTH

MAX_SELECTORS = {
    "s3-read": [_S3_MAX_ENTRY] * MAX_SELECTOR_ENTRIES_PER_SCOPE,
    "s3-object-write": [_S3_MAX_ENTRY] * MAX_SELECTOR_ENTRIES_PER_SCOPE,
    "dynamodb-item-read": [_DDB_MAX_ENTRY] * MAX_SELECTOR_ENTRIES_PER_SCOPE,
    "cloudwatch-read": [_LOG_GROUP_MAX_ENTRY] * MAX_SELECTOR_ENTRIES_PER_SCOPE,
}


def _max_selectors_for(scope_ids):
    sel = {}
    for sid in scope_ids:
        if sid in MAX_SELECTORS:
            sel[sid] = MAX_SELECTORS[sid]
        elif AWS_SCOPES[sid].selector_required:
            raise AssertionError(f"selector_required scope {sid} missing from MAX_SELECTORS")
    return sel or None


def test_every_single_scope_fits_narrowest_form():
    """No selector supplied at all (where not required) — the other extreme
    from the widest-form proof above."""
    for sid, definition in AWS_SCOPES.items():
        if definition.selector_required:
            continue
        size = _policy_size([sid], None)
        assert size <= STS_PLAINTEXT_LIMIT, f"{sid}: {size}"


# Only scopes whose compiler duplicates each selector entry across a split
# statement (s3-read: bucket + object; cloudwatch-read: bare ARN + ":*"
# sibling, on top of its own bucket/object-style split) overflow at 5x300
# alone. s3-object-write (no list actions -> one statement) and
# dynamodb-item-read (no doubling) fit even at the true maximum.
_OVERFLOWS_ALONE_AT_5X300 = {"s3-read", "cloudwatch-read"}


@pytest.mark.parametrize("sid", sorted(MAX_SELECTORS))
def test_single_selector_supporting_scope_at_5x300_maximum(sid):
    """True worst case per scope: MAX_SELECTOR_ENTRIES_PER_SCOPE entries of
    MAX_SELECTOR_ENTRY_LENGTH chars each — the largest legal selector input a
    caller can submit without tripping the per-scope/per-entry caps.

    dynamodb-item-read and s3-object-write fit even at 5x300 (no per-entry
    statement duplication for either) — real proof the guard does not
    needlessly reject legitimate maximal requests.

    s3-read and cloudwatch-read overflow at 5x300 with a SINGLE scope
    requested, which is why the guard — not MAX_SCOPES_PER_REQUEST, whose
    floor of 1 cannot reach a single-scope overage — is the correct fix: now
    proven to reject them with a message naming the 2048 limit."""
    if sid in _OVERFLOWS_ALONE_AT_5X300:
        with pytest.raises(PolicyViolation, match="2048") as excinfo:
            compile_session_policy([sid], {sid: MAX_SELECTORS[sid]})
        assert "compiled session policy is" in str(excinfo.value)
    else:
        size = _policy_size([sid], {sid: MAX_SELECTORS[sid]})
        assert size <= STS_PLAINTEXT_LIMIT, f"{sid}: {size}"


def test_every_combination_up_to_max_at_5x300_maximum_is_rejected_or_fits():
    """Same combinations as the brief's proof, but every selector-supporting
    scope in the combo gets the true 5x300 maximum instead of one short entry.
    Every combination either fits under the limit or is correctly rejected by
    the guard naming 2048 — never silently returns an oversized policy."""
    for n in range(2, MAX_SCOPES_PER_REQUEST + 1):
        for combo in combinations(sorted(AWS_SCOPES), n):
            selectors = _max_selectors_for(combo)
            try:
                policy = compile_session_policy(list(combo), selectors)
            except PolicyViolation as exc:
                assert "2048" in str(exc), f"{combo}: unexpected violation {exc!r}"
                continue
            size = len(policy.encode("utf-8"))
            assert size <= STS_PLAINTEXT_LIMIT, f"{combo}: {size}"


def test_absolute_worst_case_all_scopes_5x300_selectors_is_rejected():
    """The single largest input this catalog can ever be asked to compile:
    every scope at once, every selector-supporting scope maxed at 5x300. Must
    be rejected by the guard, not silently returned oversized."""
    all_scopes = sorted(AWS_SCOPES)
    with pytest.raises(PolicyViolation, match="2048") as excinfo:
        compile_session_policy(all_scopes, _max_selectors_for(all_scopes))
    size = _policy_size(all_scopes, _max_selectors_for(all_scopes))
    assert size == 9234, (
        f"recorded absolute-worst-case size changed: was 9234, now {size} -- "
        "re-measure and update this pin deliberately if the catalog or its "
        "selector caps changed"
    )
    assert "fewer scopes or fewer/shorter resource selectors" in str(excinfo.value)




def test_realistic_combination_with_cloudwatch_selector_is_currently_rejected():
    """BLOCKED, not a passing proof: the brief's own WORST_SELECTORS sample
    (63-char bucket + 200-char prefix for both s3 scopes, a 200-char DynamoDB
    table name) plus ANY cloudwatch-read log-group selector — even the
    structurally minimal one, just the ARN prefix plus a single-character log
    group name (47 chars, shorter than any real ARN) — overflows the guard.

    Measured: WORST_SELECTORS alone (no cloudwatch selector) compiles to
    2006 bytes, 42 bytes of headroom under 2048. Adding cloudwatch-read's
    minimal-possible selector adds ~100 bytes regardless of ARN length,
    because _compile_log_group always emits TWO statements for this scope
    (the account-level metrics actions pinned to Resource: "*", plus the
    logs actions bound to the selector ARN + its ":*" sibling) — that
    ~100-byte floor is independent of how short the ARN text is. No ARN
    length closes a 42-byte gap against a ~100-byte fixed floor, so shortening
    the proof's ARN (the ruling's suggested fallback) cannot succeed here.

    This documents that WORST_SELECTORS itself is not a realistic combination
    proof shape: its s3/dynamodb entries are adversarial maxima (63+200 and
    200 chars), not realistic values, which is what manufactures the
    razor-thin 42-byte headroom in the first place. A genuinely realistic
    combination — short, real-world-shaped selectors on every scope,
    including cloudwatch-read — fits with wide margin; see
    test_realistic_short_selectors_on_all_scopes_fit below. Changing
    WORST_SELECTORS itself is the controller's call, not this task's, per the
    ruling's "instead of weakening anything.\""""
    all_scopes = sorted(AWS_SCOPES)
    assert len(all_scopes) <= MAX_SCOPES_PER_REQUEST, (
        "MAX_SCOPES_PER_REQUEST was lowered below the catalog size; this test "
        "no longer measures the intended boundary -- rescope it to the "
        "largest still-permitted combination"
    )

    baseline_size = _policy_size(all_scopes, WORST_SELECTORS)
    assert baseline_size == 2006, f"WORST_SELECTORS baseline changed: {baseline_size}"

    minimal_log_group_arn = _LOG_GROUP_ARN_PREFIX + "x"  # 47 chars: shorter than any real ARN
    assert len(minimal_log_group_arn) == 47

    with_minimal_selectors = dict(WORST_SELECTORS)
    with_minimal_selectors["cloudwatch-read"] = [minimal_log_group_arn]

    with pytest.raises(PolicyViolation, match="2048") as excinfo:
        compile_session_policy(all_scopes, with_minimal_selectors)
    minimal_size = _policy_size(all_scopes, with_minimal_selectors)
    assert minimal_size == 2106, (
        f"recorded minimal-cloudwatch-selector overage changed: was 2106, now "
        f"{minimal_size} -- even the shortest structurally valid log-group "
        "ARN still overflows; re-measure if the catalog or compilers changed"
    )
    assert "2048" in str(excinfo.value)


def test_realistic_short_selectors_on_all_scopes_fit():
    """The proof shape the ruling actually wants, once WORST_SELECTORS itself
    is recognized as adversarial rather than realistic (see the BLOCKED test
    above): short, real-world-shaped selectors on every scope, including a
    realistic cloudwatch-read log-group ARN. Recorded as the recommended
    replacement shape for a future WORST_SELECTORS revision -- not proposed
    as a change to WORST_SELECTORS itself, since that's the controller's
    call."""
    realistic_selectors = {
        "s3-read": ["my-app-bucket-prod/uploads"],
        "s3-object-write": ["my-app-bucket-prod/uploads"],
        "dynamodb-item-read": ["arn:aws:dynamodb:us-east-1:123456789012:table/Orders"],
        "cloudwatch-read": ["arn:aws:logs:us-east-1:123456789012:log-group:/aws/lambda/cloud-access-bot"],
    }
    assert len(realistic_selectors["cloudwatch-read"][0]) == 74  # ~80 chars, per the ruling
    all_scopes = sorted(AWS_SCOPES)
    size = _policy_size(all_scopes, realistic_selectors)
    assert size <= STS_PLAINTEXT_LIMIT, f"{all_scopes}: {size}"
    assert size == 1445, f"recorded realistic-combination size changed: was 1445, now {size}"




def test_guard_boundary_at_and_just_over_limit():
    """A compiled policy at EXACTLY the STS limit is accepted; one byte over
    is rejected. Proves the guard's comparison is `>`, not `>=` (2048 itself
    is an allowed size, not a disallowed one) at the exact constant, not just
    "somewhere near it".

    Uses s3-read (its own compiler doubles each entry across a bucket +
    object statement) because it's the smallest-input scope that can
    actually reach 2048 with legal, in-cap selectors — dynamodb-item-read
    and s3-object-write top out at 1722B/1709B even at the true 5x300
    maximum (see test_single_selector_supporting_scope_at_5x300_maximum) and
    so can never be pushed across this boundary without violating
    MAX_SELECTOR_ENTRY_LENGTH or MAX_SELECTOR_ENTRIES_PER_SCOPE, which would
    test a different guard.

    Varying all 5 entries in lockstep only moves the compiled size in 5-byte
    steps (one prefix char x 5 identical entries), which cannot land exactly
    on 2048. Fixing 4 entries and varying only the 5th gives byte-level
    granularity — each character added to just that one entry costs exactly
    1 byte — so an exact hit is reachable. Searched programmatically (not
    hardcoded) so this survives small catalog/compiler edits that shift the
    JSON scaffolding size."""
    bucket = _S3_BUCKET

    def _entry(prefix_len):
        return bucket + "/" + "p" * prefix_len if prefix_len else bucket

    def _size_for_varying_entry(varying_prefix_len):
        selectors = [_entry(201)] * 4 + [_entry(varying_prefix_len)]
        return _policy_size(["s3-read"], {"s3-read": selectors})

    # Binary search the varying entry's prefix length for the exact byte that
    # lands the compiled policy at STS_PLAINTEXT_LIMIT. Bounded by
    # MAX_SELECTOR_ENTRY_LENGTH so the search never proposes an entry the
    # per-entry cap would itself reject.
    max_prefix_len = MAX_SELECTOR_ENTRY_LENGTH - len(bucket) - 1
    lo, hi = 0, max_prefix_len
    exact_hit_prefix_len = None
    while lo <= hi:
        mid = (lo + hi) // 2
        size = _size_for_varying_entry(mid)
        if size == STS_PLAINTEXT_LIMIT:
            exact_hit_prefix_len = mid
            break
        if size < STS_PLAINTEXT_LIMIT:
            lo = mid + 1
        else:
            hi = mid - 1
    assert exact_hit_prefix_len is not None, (
        "no varying-entry prefix length in range landed the compiled policy "
        "exactly on STS_PLAINTEXT_LIMIT -- byte-granular search failed; the "
        "compiler's JSON scaffolding may have changed shape"
    )

    at_limit_selectors = [_entry(201)] * 4 + [_entry(exact_hit_prefix_len)]
    at_limit_policy = compile_session_policy(["s3-read"], {"s3-read": at_limit_selectors})
    at_limit_size = len(at_limit_policy.encode("utf-8"))
    assert at_limit_size == STS_PLAINTEXT_LIMIT, (
        f"exact-hit search invariant violated: {at_limit_size} != {STS_PLAINTEXT_LIMIT}"
    )

    over_limit_selectors = [_entry(201)] * 4 + [_entry(exact_hit_prefix_len + 1)]
    with pytest.raises(PolicyViolation, match="2048") as excinfo:
        compile_session_policy(["s3-read"], {"s3-read": over_limit_selectors})
    over_size = _size_for_varying_entry(exact_hit_prefix_len + 1)
    assert over_size == STS_PLAINTEXT_LIMIT + 1, (
        f"one-byte-over selector landed at {over_size}, not "
        f"{STS_PLAINTEXT_LIMIT + 1} -- expected exactly one byte past the limit"
    )
    assert "compiled session policy is" in str(excinfo.value)


def test_measured_size_boundaries_recorded():
    """Not a size proof — a recorded measurement of the actual boundaries, so
    the numbers in task-4-report.md are backed by an assertion instead of
    prose. Pins the exact per-scope max entry count (at 300 chars) that fits
    2048 bytes today, and the brief's own worst-case combination size."""
    boundaries = {}
    for sid, entry in (
        ("s3-read", _S3_MAX_ENTRY),
        ("s3-object-write", _S3_MAX_ENTRY),
        ("dynamodb-item-read", _DDB_MAX_ENTRY),
        ("cloudwatch-read", _LOG_GROUP_MAX_ENTRY),
    ):
        best = 0
        for n in range(1, MAX_SELECTOR_ENTRIES_PER_SCOPE + 1):
            try:
                policy = compile_session_policy([sid], {sid: [entry] * n})
            except PolicyViolation:
                continue
            size = len(policy.encode("utf-8"))
            if size <= STS_PLAINTEXT_LIMIT:
                best = n
        boundaries[sid] = best

    assert boundaries == {
        "s3-read": 4,
        "s3-object-write": 5,
        "dynamodb-item-read": 5,
        "cloudwatch-read": 2,
    }

    largest_brief_combo_size = max(
        _policy_size(list(combo), _selectors_for(combo))
        for n in range(1, MAX_SCOPES_PER_REQUEST + 1)
        for combo in combinations(sorted(AWS_SCOPES), n)
    )
    assert largest_brief_combo_size <= STS_PLAINTEXT_LIMIT
    # Recorded for the report, not a live regression trigger: the brief's
    # worst-case combination (all 5 scopes, single short entry per selector
    # scope) tops out well under the limit today. If this equality ever
    # breaks because a scope's action list changed, that's expected --
    # re-measure and update the pinned number rather than treating it as a
    # failure.
    assert largest_brief_combo_size == 2006, (
        f"recorded brief-combination max changed: was 2006, now "
        f"{largest_brief_combo_size} -- re-measure and update this pin "
        "deliberately if the catalog's action lists changed"
    )


# ---------------------------------------------------------------------------
# Task 21: Tencent/Alicloud size proofs -- the same widest/narrowest +
# combination pattern as the AWS proofs above, run against EACH provider's
# OWN scope set and OWN PROVIDER_POLICY_LIMITS entry (never AWS_SCOPES or
# STS_PLAINTEXT_LIMIT -- CAM's ceiling is materially larger than STS's/RAM's,
# and a combo test that mixed providers would hit the mixed-provider
# PolicyViolation instead of measuring size). Combinations stay WITHIN one
# provider only, per the brief.
# ---------------------------------------------------------------------------

TENCENT_SCOPES = {sid: d for sid, d in SCOPES.items() if d.provider == "tencent"}
ALICLOUD_SCOPES = {sid: d for sid, d in SCOPES.items() if d.provider == "alicloud"}
assert set(TENCENT_SCOPES) == {"cos-read", "cvm-read"}
assert set(ALICLOUD_SCOPES) == {"oss-read", "ecs-read"}

CAM_LIMIT = PROVIDER_POLICY_LIMITS["tencent"]
RAM_LIMIT = PROVIDER_POLICY_LIMITS["alicloud"]
assert CAM_LIMIT == 6144
assert RAM_LIMIT == 2048

#: Max-length bucket names for each selector-capable non-AWS scope, matching
#: their own selector regex's maximum legal form (not MAX_SELECTOR_ENTRY_
#: LENGTH -- a COS/OSS bucket name is far shorter than 300 chars even at its
#: own regex's widest legal shape).
_COS_MAX_BUCKET = "a" * 50 + "-" + "1" * 20  # 71 chars: 50-char name + '-' + 20-digit appid
_OSS_MAX_BUCKET = "a" * 61 + "b"  # 62 chars, within OSS's 3-63 char bound

NON_AWS_WORST_SELECTORS = {
    "cos-read": [_COS_MAX_BUCKET] * MAX_SELECTOR_ENTRIES_PER_SCOPE,
    "oss-read": [_OSS_MAX_BUCKET] * MAX_SELECTOR_ENTRIES_PER_SCOPE,
}


def _non_aws_selectors_for(scope_ids):
    sel = {sid: NON_AWS_WORST_SELECTORS[sid] for sid in scope_ids if sid in NON_AWS_WORST_SELECTORS}
    return sel or None


class TestTencentAlicloudSizeProofs:
    def test_every_tencent_scope_fits_widest_form_under_cam_limit(self):
        for sid in TENCENT_SCOPES:
            policy = compile_session_policy([sid], _non_aws_selectors_for([sid]))
            size = len(policy.encode("utf-8"))
            assert size <= CAM_LIMIT, f"{sid}: {size}"

    def test_every_tencent_scope_fits_narrowest_form(self):
        for sid in TENCENT_SCOPES:
            policy = compile_session_policy([sid], None)
            size = len(policy.encode("utf-8"))
            assert size <= CAM_LIMIT, f"{sid}: {size}"

    def test_tencent_combination_within_provider_fits(self):
        combo = sorted(TENCENT_SCOPES)
        policy = compile_session_policy(combo, _non_aws_selectors_for(combo))
        size = len(policy.encode("utf-8"))
        assert size <= CAM_LIMIT, f"{combo}: {size}"
        # Recorded measurement, not a live regression trigger for CAM's much
        # larger ceiling -- re-measure and update deliberately if the
        # catalog's action lists or selector caps change.
        assert size == 1093, f"recorded tencent combination size changed: was 1093, now {size}"

    def test_every_alicloud_scope_fits_widest_form_under_ram_limit(self):
        for sid in ALICLOUD_SCOPES:
            policy = compile_session_policy([sid], _non_aws_selectors_for([sid]))
            size = len(policy.encode("utf-8"))
            assert size <= RAM_LIMIT, f"{sid}: {size}"

    def test_every_alicloud_scope_fits_narrowest_form(self):
        for sid in ALICLOUD_SCOPES:
            policy = compile_session_policy([sid], None)
            size = len(policy.encode("utf-8"))
            assert size <= RAM_LIMIT, f"{sid}: {size}"

    def test_alicloud_combination_within_provider_fits(self):
        combo = sorted(ALICLOUD_SCOPES)
        policy = compile_session_policy(combo, _non_aws_selectors_for(combo))
        size = len(policy.encode("utf-8"))
        assert size <= RAM_LIMIT, f"{combo}: {size}"
        assert size == 995, f"recorded alicloud combination size changed: was 995, now {size}"

    def test_mixed_provider_combination_is_refused_not_measured(self):
        """A combination spanning providers must never reach the size guard
        at all -- compile_session_policy refuses it outright (Task 21's
        provider-awareness requirement), so there is no "mixed-provider size"
        to prove fits or overflows."""
        with pytest.raises(PolicyViolation, match="one provider"):
            compile_session_policy(["cos-read", "oss-read"], None)
        with pytest.raises(PolicyViolation, match="one provider"):
            compile_session_policy(["s3-read", "cvm-read"], None)
