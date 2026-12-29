"""Shape checks on requirements.txt, deliberately not version checks.

A grouped Dependabot PR must be able to move tencentcloud common,
boto3/botocore or cryptography 50.x without a human editing tests on the
bot's branch.
"""

import re
from pathlib import Path

REQUIREMENTS = Path(__file__).parents[2] / "requirements.txt"


def _pins(path):
    """{PEP 503 normalised name: spec} for lines like "name==1.2.3" / "name[extra]==..."."""
    pins = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(r"([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*((?:==|>=|<=|~=|<|>).+)", line)
        assert match, f"unparseable requirement line: {line!r}"
        name = re.sub(r"[-_.]+", "-", match.group(1)).lower()
        pins[name] = match.group(2).strip()
    return pins


def test_tencent_common_is_pinned_exactly():
    spec = _pins(REQUIREMENTS)["tencentcloud-sdk-python-common"]
    assert re.fullmatch(r"==\d+\.\d+\.\d+", spec)


def test_botocore_is_pinned_exactly_and_in_step_with_boto3():
    pins = _pins(REQUIREMENTS)
    assert pins["boto3"].startswith("==") and pins["botocore"] == pins["boto3"]


def test_every_runtime_requirement_is_an_exact_pin_except_the_certifi_floor():
    for name, spec in _pins(REQUIREMENTS).items():
        if name == "certifi":
            assert spec.startswith(">=")
        else:
            assert spec.startswith("=="), (name, spec)


def test_cryptography_stays_below_the_alicloud_openapi_cap():
    major = int(_pins(REQUIREMENTS)["cryptography"].removeprefix("==").split(".")[0])
    assert major < 51


def test_transitive_starlette_and_pydantic_are_pinned_exactly():
    pins = _pins(REQUIREMENTS)
    for name in ("starlette", "pydantic"):
        assert pins[name].startswith("=="), name
