"""The step-1 inventory script is read-only by construction (2026-09-01
minimal public-exposure reduction, spec step 1). An operator runs this with
standing AdministratorAccess, so it must be incapable of changing anything.
"""

import re
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from scripts import exposure_inventory


class _ResourceNotFoundException(ClientError):
    """Stands in for the real client.exceptions.ResourceNotFoundException,
    which botocore generates dynamically as a ClientError subclass per
    service/operation -- not importable as a fixed class. Subclassing
    ClientError here (rather than a plain Exception) matches that real
    shape closely enough that a collector written against
    `except lambda_client.exceptions.ResourceNotFoundException` cannot
    accidentally pass this test by catching bare Exception instead.
    """


def _fake_lambda_client(paginator, function_url_side_effect):
    return SimpleNamespace(
        get_paginator=lambda name: paginator,
        get_function_url_config=MagicMock(side_effect=function_url_side_effect),
        exceptions=SimpleNamespace(ResourceNotFoundException=_ResourceNotFoundException),
    )


def test_the_script_contains_no_mutating_api_call():
    text = open(exposure_inventory.__file__).read()
    # Deliberately a broad prefix sweep, not a curated denylist: any boto3
    # method starting with one of these mutates.
    forbidden = re.findall(
        r"\.(create_|delete_|update_|put_|attach_|detach_|add_|remove_|tag_|untag_|invoke)\w*\(",
        text,
    )

    assert forbidden == [], forbidden


def test_the_expected_lambda_set_is_the_five_functions():
    assert set(exposure_inventory.EXPECTED_LAMBDAS) == {
        "cloud-access-bot-main",
        "cloud-access-bot-revoke",
        "cloud-access-bot-api",
        "cloud-access-bot-agent-vend",
        "cloud-access-bot-grant-worker",
    }


def test_the_report_flags_an_unexpected_function_and_any_function_url():
    inventory = {
        "lambdas": ["cloud-access-bot-revoke", "cloud-access-bot-mystery"],
        "function_urls": ["cloud-access-bot-api"],
        "roles": [],
        "apis": [],
        "ecr": [],
    }

    report = exposure_inventory.render_report(inventory)

    assert "UNEXPECTED" in report
    assert "cloud-access-bot-mystery" in report
    # Spec section 6: no aws_lambda_function_url may exist. A live one is a
    # blocker, not a note.
    assert "BLOCKER" in report
    assert "cloud-access-bot-api" in report


def test_collect_inventory_uses_only_the_injected_session():
    session = MagicMock()
    paginator = MagicMock()
    paginator.paginate.return_value = [{"Functions": [{"FunctionName": "cloud-access-bot-revoke"}]}]
    not_found = _ResourceNotFoundException(
        {"Error": {"Code": "ResourceNotFoundException", "Message": "not found"}},
        "GetFunctionUrlConfig",
    )
    session.client.return_value = _fake_lambda_client(paginator, function_url_side_effect=not_found)

    inventory = exposure_inventory.collect_inventory(session)

    assert "cloud-access-bot-revoke" in inventory["lambdas"]
    assert inventory["function_urls"] == []


def test_collect_inventory_excludes_functions_outside_the_prefix():
    session = MagicMock()
    paginator = MagicMock()
    paginator.paginate.return_value = [
        {
            "Functions": [
                {"FunctionName": "cloud-access-bot-revoke"},
                {"FunctionName": "some-other-teams-lambda"},
            ]
        }
    ]
    not_found = _ResourceNotFoundException(
        {"Error": {"Code": "ResourceNotFoundException", "Message": "not found"}},
        "GetFunctionUrlConfig",
    )
    session.client.return_value = _fake_lambda_client(paginator, function_url_side_effect=not_found)

    inventory = exposure_inventory.collect_inventory(session)

    assert inventory["lambdas"] == ["cloud-access-bot-revoke"]
    assert "some-other-teams-lambda" not in inventory["lambdas"]


def test_collect_inventory_propagates_a_non_not_found_error_from_the_function_url_probe():
    # Critical: a bare `except Exception` around get_function_url_config
    # would swallow AccessDenied/Throttling/a typo'd kwarg the same way it
    # swallows the real ResourceNotFoundException -- silently printing "no
    # Function URL" (the all-clear) on the script's only BLOCKER check. Only
    # ResourceNotFoundException may be caught; everything else must reach
    # the caller.
    session = MagicMock()
    paginator = MagicMock()
    paginator.paginate.return_value = [{"Functions": [{"FunctionName": "cloud-access-bot-revoke"}]}]
    access_denied = ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "not authorized"}},
        "GetFunctionUrlConfig",
    )
    session.client.return_value = _fake_lambda_client(paginator, function_url_side_effect=access_denied)

    with pytest.raises(ClientError):
        exposure_inventory.collect_inventory(session)


def test_collect_inventory_propagates_a_plain_exception_from_the_function_url_probe():
    # Same guarantee as above, for a non-botocore failure (e.g. a typo'd
    # kwarg raising TypeError, or any bug surfacing as a plain exception) --
    # not just a ClientError variant.
    session = MagicMock()
    paginator = MagicMock()
    paginator.paginate.return_value = [{"Functions": [{"FunctionName": "cloud-access-bot-revoke"}]}]
    session.client.return_value = _fake_lambda_client(paginator, function_url_side_effect=RuntimeError("boom"))

    with pytest.raises(RuntimeError):
        exposure_inventory.collect_inventory(session)
