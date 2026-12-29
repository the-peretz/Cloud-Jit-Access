"""Check the API capacity calculation and the example Lambda concurrency budget."""

from __future__ import annotations

import math
import re

from tests.terraform._hcl import all_tf_text, block, function_block, no_comments, tf_text

API_WARM_P95_SECONDS = 0.458
COLD_WAVE_HEADROOM = 1.3


def _reserved(filename: str, function: str) -> int:
    body = function_block(no_comments(tf_text(filename)), function)
    return int(re.search(r"reserved_concurrent_executions\s*=\s*(\d+)", body).group(1))


def test_the_api_reservation_covers_the_v1_stage_rate():
    """Reserve concurrency for the stage rate and cold-start headroom."""
    stage = block(
        no_comments(tf_text("api_v1.tf")),
        "aws_apigatewayv2_stage",
        "api_v1_default",
    )
    rate = int(re.search(r"default_route_settings\s*\{[^}]*throttling_rate_limit\s*=\s*(\d+)", stage).group(1))
    assert _reserved("api_v1.tf", "api") >= math.ceil(rate * API_WARM_P95_SECONDS * COLD_WAVE_HEADROOM)


# Example account quota and unreserved floor.
ACCOUNT_CONCURRENCY_QUOTA = 1000
AWS_UNRESERVED_FLOOR = 100
# Include a margin for functions managed separately.
RESERVED_OUTSIDE_THIS_CONFIG = 36


def test_every_reservation_is_a_literal_and_the_total_leaves_the_unreserved_floor():
    total = 0
    for filename, text in all_tf_text().items():
        for raw in re.findall(r"^\s*reserved_concurrent_executions\s*=\s*(\S+)\s*$", no_comments(text), re.M):
            assert raw.isdigit(), f"{filename}: reservation {raw!r} is not a literal this budget can read"
            total += int(raw)
    assert total + RESERVED_OUTSIDE_THIS_CONFIG <= ACCOUNT_CONCURRENCY_QUOTA - AWS_UNRESERVED_FLOOR
