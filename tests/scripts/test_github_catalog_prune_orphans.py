"""The owner-gated orphan cleanup: dry-run by default, floors from both pointers."""

import json
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from moto import mock_aws

from scripts import github_catalog_prune_orphans as prune

TABLE = "CloudAccess-GitHubCatalog"
NOW = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
OLD = int((NOW - timedelta(days=3)).timestamp() * 1_000_000)  # base for "old" generations


def gen(n: int) -> int:
    """Old generation ``n`` (strictly ordered, all older than the 1 h cutoff)."""
    return OLD + n


@pytest.fixture
def table():
    with mock_aws():
        dynamodb = boto3.resource("dynamodb", region_name="us-east-1")
        dynamodb.create_table(
            TableName=TABLE,
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        yield dynamodb.Table(TABLE)


def seed(table, *, catalog=True, identity=True):
    if catalog:
        table.put_item(
            Item={"pk": "CURRENT", "sk": "CATALOG", "generation": gen(300), "previous_generations": [gen(200)]}
        )
    if identity:
        table.put_item(
            Item={
                "pk": "CURRENT",
                "sk": "IDENTITY",
                "generation": gen(500),
                "previous_generations": [gen(400), gen(300)],
            }
        )
    table.put_item(Item={"pk": "STATUS", "sk": "CATALOG", "note": "x"})
    table.put_item(Item={"pk": "STATUS", "sk": "IDENTITY", "note": "x"})
    for g in (100, 200, 300):
        table.put_item(Item={"pk": f"SNAPSHOT#{gen(g)}", "sk": f"REPO#{g}"})
    for g in (100, 200, 300, 400, 500):
        table.put_item(Item={"pk": f"SNAPSHOT#{gen(g)}", "sk": f"IDENTITY#{g}"})
    # A newer, still-staging generation, and an unknown prefix at a very old generation.
    table.put_item(Item={"pk": f"SNAPSHOT#{gen(600)}", "sk": "REPO#600"})
    table.put_item(Item={"pk": f"SNAPSHOT#{gen(600)}", "sk": "IDENTITY#600"})
    table.put_item(Item={"pk": f"SNAPSHOT#{gen(50)}", "sk": "XYZ#50"})


def keys(table) -> set[tuple[str, str]]:
    items, kwargs = [], {}
    while True:
        page = table.scan(**kwargs)
        items += page["Items"]
        if "LastEvaluatedKey" not in page:
            return {(i["pk"], i["sk"]) for i in items}
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def run_main(table, *args, **kwargs):
    lines: list[str] = []
    kwargs.setdefault("sleep", lambda _s: None)
    client = table.meta.client
    import builtins

    original = builtins.print
    builtins.print = lambda *a, **k: lines.append(" ".join(str(x) for x in a))
    try:
        code = prune.main(["--table", TABLE, *args], client=client, now=NOW, **kwargs)
    finally:
        builtins.print = original
    return code, [json.loads(line) for line in lines]


def test_dry_run_reports_and_deletes_nothing(table):
    seed(table)
    before = keys(table)

    code, lines = run_main(table)

    assert code == 0
    assert keys(table) == before
    by_prefix = {line["prefix"]: line for line in lines if "prefix" in line}
    assert by_prefix["REPO#"]["orphans"] == 1
    assert by_prefix["REPO#"]["distinct_generations"] == 1
    assert by_prefix["REPO#"]["oldest"] == by_prefix["REPO#"]["newest"] == gen(100)
    assert by_prefix["IDENTITY#"]["orphans"] == 2
    assert by_prefix["IDENTITY#"]["distinct_generations"] == 2
    assert (by_prefix["IDENTITY#"]["oldest"], by_prefix["IDENTITY#"]["newest"]) == (gen(100), gen(200))
    assert lines[-1]["deleted"] == 0


def test_apply_deletes_only_rows_older_than_every_retained_generation_of_their_prefix(table):
    seed(table)

    code, lines = run_main(table, "--apply")

    assert code == 0
    remaining = keys(table)
    assert (f"SNAPSHOT#{gen(100)}", "REPO#100") not in remaining
    assert (f"SNAPSHOT#{gen(200)}", "REPO#200") in remaining
    assert (f"SNAPSHOT#{gen(300)}", "REPO#300") in remaining
    assert (f"SNAPSHOT#{gen(100)}", "IDENTITY#100") not in remaining
    # Gen 200 is below the IDENTITY floor but retained by the CATALOG pointer:
    # the per-batch protected set spans BOTH pointers, so it is kept (safe side).
    for g in (200, 300, 400, 500):
        assert (f"SNAPSHOT#{gen(g)}", f"IDENTITY#{g}") in remaining
    assert lines[-1]["deleted"] == 2


def test_pointer_and_status_rows_survive(table):
    seed(table)

    run_main(table, "--apply")

    remaining = keys(table)
    for key in (("CURRENT", "CATALOG"), ("CURRENT", "IDENTITY"), ("STATUS", "CATALOG"), ("STATUS", "IDENTITY")):
        assert key in remaining


def test_a_newer_staging_generation_survives(table):
    seed(table)

    run_main(table, "--apply")

    remaining = keys(table)
    assert (f"SNAPSHOT#{gen(600)}", "REPO#600") in remaining
    assert (f"SNAPSHOT#{gen(600)}", "IDENTITY#600") in remaining


def test_rows_younger_than_min_age_survive(table):
    """Pointers sit far in the future relative to these rows, so only the age
    cutoff protects them: generations computed from ``now``."""
    table.put_item(
        Item={
            "pk": "CURRENT",
            "sk": "CATALOG",
            "generation": int(NOW.timestamp() * 1_000_000),
            "previous_generations": [],
        }
    )
    # Pointer generation is NOW itself, so both rows are numerically older than it.
    table.put_item(
        Item={
            "pk": "CURRENT",
            "sk": "IDENTITY",
            "generation": int(NOW.timestamp() * 1_000_000),
            "previous_generations": [],
        }
    )
    young = int((NOW - timedelta(minutes=10)).timestamp() * 1_000_000)
    old = int((NOW - timedelta(hours=2)).timestamp() * 1_000_000)
    for g in (young, old):
        table.put_item(Item={"pk": f"SNAPSHOT#{g}", "sk": "IDENTITY#x"})
    code, _ = run_main(table, "--apply")

    assert code == 0
    remaining = keys(table)
    assert (f"SNAPSHOT#{young}", "IDENTITY#x") in remaining
    assert (f"SNAPSHOT#{old}", "IDENTITY#x") not in remaining


def test_an_unknown_prefix_or_non_integer_generation_is_skipped(table):
    seed(table)
    table.put_item(Item={"pk": "SNAPSHOT#notanumber", "sk": "REPO#1"})

    code, lines = run_main(table, "--apply")

    assert code == 0
    remaining = keys(table)
    assert (f"SNAPSHOT#{gen(50)}", "XYZ#50") in remaining
    assert ("SNAPSHOT#notanumber", "REPO#1") in remaining
    assert lines[-1]["unrecognised_rows"] == 2


@pytest.mark.parametrize("missing", ["catalog", "identity"])
def test_a_missing_pointer_exits_2_and_deletes_nothing(table, missing):
    seed(table, catalog=missing != "catalog", identity=missing != "identity")
    before = keys(table)

    code, _ = run_main(table, "--apply")

    assert code == 2
    assert keys(table) == before


def test_unprocessed_items_that_never_clear_exit_1_and_are_reported(table):
    seed(table)
    client = table.meta.client
    real = client.batch_write_item
    calls = []

    def never_clears(*, RequestItems):
        calls.append(RequestItems)
        return {"UnprocessedItems": dict(RequestItems)}

    client.batch_write_item = never_clears
    try:
        code, lines = run_main(table, "--apply")
    finally:
        client.batch_write_item = real

    assert code == 1
    assert lines[-1]["unprocessed"] == 2
    assert lines[-1]["deleted"] == 0
    assert len(calls) == prune.MAX_UNPROCESSED_RETRIES


def _extras(table, n=30):
    for i in range(n):  # two batches of orphans
        table.put_item(Item={"pk": f"SNAPSHOT#{gen(10)}", "sk": f"IDENTITY#extra{i}"})


def _hook_after_first_batch(table, action):
    client = table.meta.client
    real = client.batch_write_item
    state = {"n": 0}

    def wrapped(*, RequestItems):
        state["n"] += 1
        result = real(RequestItems=RequestItems)
        if state["n"] == 1:
            action()
        return result

    client.batch_write_item = wrapped
    return state, lambda: setattr(client, "batch_write_item", real)


def test_a_pointer_that_advances_mid_run_never_loses_a_new_generation_and_the_run_continues(table):
    seed(table)
    _extras(table)
    # Rows of a generation that only becomes retained mid-run, plus one that is
    # published mid-run. Both are numerically below the age cutoff, so only the
    # recomputed protected set can save them.
    table.put_item(Item={"pk": f"SNAPSHOT#{gen(11)}", "sk": "IDENTITY#late"})
    table.put_item(Item={"pk": f"SNAPSHOT#{gen(12)}", "sk": "IDENTITY#new"})

    def advance():
        table.put_item(
            Item={"pk": "CURRENT", "sk": "IDENTITY", "generation": gen(550), "previous_generations": [gen(11), gen(12)]}
        )

    state, restore = _hook_after_first_batch(table, advance)
    try:
        code, lines = run_main(table, "--apply")
    finally:
        restore()

    assert code == 0
    assert state["n"] >= 2, "the run did not continue after the advance"
    remaining = keys(table)
    assert (f"SNAPSHOT#{gen(11)}", "IDENTITY#late") in remaining
    assert (f"SNAPSHOT#{gen(12)}", "IDENTITY#new") in remaining
    assert lines[-1]["protected_skipped"] >= 1
    assert (f"SNAPSHOT#{gen(100)}", "REPO#100") not in remaining


def test_a_pointer_that_moves_backwards_aborts_before_the_next_batch(table):
    seed(table)
    _extras(table)

    def regress():
        table.put_item(Item={"pk": "CURRENT", "sk": "IDENTITY", "generation": gen(450), "previous_generations": []})

    state, restore = _hook_after_first_batch(table, regress)
    try:
        code, lines = run_main(table, "--apply")
    finally:
        restore()

    assert code == 3
    assert state["n"] == 1, "a second batch was written after the pointer moved backwards"
    assert lines[-1]["deleted"] == 25


def test_a_pointer_that_goes_missing_mid_run_aborts_before_the_next_batch(table):
    seed(table)
    _extras(table)

    state, restore = _hook_after_first_batch(table, lambda: table.delete_item(Key={"pk": "CURRENT", "sk": "CATALOG"}))
    try:
        code, lines = run_main(table, "--apply")
    finally:
        restore()

    assert code == 3
    assert state["n"] == 1
    assert lines[-1]["deleted"] == 25


def test_the_rate_budget_paces_batches(table):
    seed(table)
    for i in range(50):
        table.put_item(Item={"pk": f"SNAPSHOT#{gen(10)}", "sk": f"IDENTITY#extra{i}"})
    slept = []
    clock = {"t": 0.0}

    def fake_sleep(seconds):
        slept.append(seconds)
        clock["t"] += seconds

    code, _ = run_main(table, "--apply", "--max-deletes-per-second", "50", sleep=fake_sleep, clock=lambda: clock["t"])

    assert code == 0
    assert sum(slept) >= 52 / 50 - 1e-9, f"deleted 52 rows at 50/s but only waited {sum(slept)}s"


class _RecordingClient:
    """Wraps a real client; records scan kwargs and every call."""

    def __init__(self, client):
        self._client = client
        self.scans: list[dict] = []
        self.calls = 0

    def scan(self, **kwargs):
        self.calls += 1
        self.scans.append(dict(kwargs))
        return self._client.scan(**kwargs)

    def __getattr__(self, name):
        self.calls += 1
        return getattr(self._client, name)


def _paged(client):
    """Force one-row pages so continuation pages exist."""
    real = client.scan

    def scan(**kwargs):
        return real(Limit=1, **kwargs)

    client.scan = scan


def test_segment_is_passed_on_first_and_continuation_pages(table):
    seed(table)
    recorder = _RecordingClient(table.meta.client)
    _paged(recorder)

    list(prune._scan_keys(recorder, TABLE, (0, 1)))

    assert len(recorder.scans) > 1
    for call in recorder.scans:
        assert (call["Segment"], call["TotalSegments"]) == (0, 1)
    assert "ExclusiveStartKey" in recorder.scans[-1]


def test_no_segment_keys_when_unset(table):
    seed(table)
    recorder = _RecordingClient(table.meta.client)
    _paged(recorder)

    list(prune._scan_keys(recorder, TABLE))

    assert len(recorder.scans) > 1
    for call in recorder.scans:
        assert "Segment" not in call and "TotalSegments" not in call


@pytest.mark.parametrize(
    "args",
    [
        ["--segment", "0"],
        ["--total-segments", "8"],
        ["--segment", "8", "--total-segments", "8"],
        ["--segment", "-1", "--total-segments", "8"],
        ["--segment", "0", "--total-segments", "0"],
        ["--segment", "0", "--total-segments", "1000001"],
    ],
)
def test_cli_rejects_bad_segment_options_without_any_client_call(table, args):
    recorder = _RecordingClient(table.meta.client)

    with pytest.raises(SystemExit) as exc:
        prune.main(["--table", TABLE, *args], client=recorder, now=NOW)

    assert exc.value.code != 0
    assert recorder.calls == 0


def test_output_lines_carry_segment_only_when_set(table):
    seed(table)

    _, with_segment = run_main(table, "--segment", "2", "--total-segments", "4")
    _, without = run_main(table)

    assert with_segment and all(line["segment"] == 2 for line in with_segment)
    assert without and all("segment" not in line for line in without)


def test_segments_together_cover_the_table_and_delete_the_same_rows(table):
    seed(table)

    codes = [run_main(table, "--apply", "--segment", str(n), "--total-segments", "3")[0] for n in range(3)]

    assert codes == [0, 0, 0]
    remaining = keys(table)
    assert (f"SNAPSHOT#{gen(100)}", "REPO#100") not in remaining
    assert (f"SNAPSHOT#{gen(100)}", "IDENTITY#100") not in remaining
    assert (f"SNAPSHOT#{gen(200)}", "REPO#200") in remaining


def test_backwards_pointer_aborts_with_segment_set_and_error_line_carries_segment(table):
    seed(table)
    _extras(table)

    def back():
        table.put_item(
            Item={"pk": "CURRENT", "sk": "IDENTITY", "generation": gen(450), "previous_generations": [gen(400)]}
        )

    state, restore = _hook_after_first_batch(table, back)
    try:
        code, lines = run_main(table, "--apply", "--segment", "0", "--total-segments", "1")
    finally:
        restore()

    assert code == 3
    assert state["n"] == 1
    error = next(line for line in lines if line.get("error") == "pointer_unsafe")
    assert error["segment"] == 0


def test_run_passes_the_segment_to_every_scan_call(table):
    seed(table)
    recorder = _RecordingClient(table.meta.client)
    _paged(recorder)

    code = prune.run(
        recorder,
        table=TABLE,
        apply=False,
        min_age_hours=1.0,
        max_deletes_per_second=400.0,
        now=NOW,
        sleep=lambda _s: None,
        clock=lambda: 0.0,
        out=lambda _line: None,
        segment=(0, 1),
    )

    assert code == 0
    assert len(recorder.scans) > 1
    for call in recorder.scans:
        assert (call["Segment"], call["TotalSegments"]) == (0, 1)


def test_a_per_org_snapshot_partition_is_never_classified_as_an_orphan():
    """``SNAPSHOT#<org>#<gen>`` is the per-organization shape. The one-off
    prune only understands the legacy ``SNAPSHOT#<int>`` shape and must leave
    the new one alone rather than parse the org id as an ancient generation."""
    from scripts.github_catalog_prune_orphans import _classify

    thresholds = {"REPO#": 10**30, "IDENTITY#": 10**30}
    item = {"pk": "SNAPSHOT#10000001#1788609600000000", "sk": "REPO#1"}

    assert _classify(item, thresholds) == (None, None, False)


def test_the_prune_script_skips_per_org_partitions():
    thresholds = {"REPO#": 10**30, "IDENTITY#": 10**30}
    item = {"pk": "SNAPSHOT#10000001#1734000000000000", "sk": "REPO#1"}
    assert prune._classify(item, thresholds) == (None, None, False)
