import logging
from unittest.mock import MagicMock, patch

import pytest

from src.core.provider_catalog import permission_config_key
from src.core.provider_registry import get
from src.services.sync import format_role_catalog_alert, sync_aws_permission_sets


def _run(entry_id, fetched, previous, *, post_effect=None):
    provider = MagicMock()
    provider.list_permission_sets.return_value = fetched
    entry = get(entry_id)
    key = permission_config_key(entry)
    with (
        patch("src.services.sync.get_config_value", side_effect=lambda k, **_: {key: previous}.get(k)),
        patch("src.services.sync.set_config_value") as write,
        patch("src.services.sync.post_ops_text", side_effect=post_effect) as post,
        patch("src.services.sync.get_slack_client"),
    ):
        result = sync_aws_permission_sets(provider, entry)
    return result, post, write


def test_a_new_aws_permission_set_posts_one_added_alert():
    fetched = {"A": "arn:aws:sso:::permissionSet/ssoins-1/ps-1", "B": "arn:aws:sso:::permissionSet/ssoins-1/ps-2"}
    result, post, write = _run("aws", fetched, {"A": fetched["A"]})
    assert result == fetched
    write.assert_called_once()
    post.assert_called_once()
    assert post.call_args.args[1] == format_role_catalog_alert("aws", {}, ["B"])


def test_a_removed_aws_permission_set_names_its_ps_id():
    old = {"A": "arn:aws:sso:::permissionSet/ssoins-1/ps-1", "B": "arn:aws:sso:::permissionSet/ssoins-1/ps-2"}
    _, post, _ = _run("aws", {"B": old["B"]}, old)
    assert post.call_args.args[1] == format_role_catalog_alert("aws", {"A": "ps-1"}, [])
    assert "A (ps-1)" in post.call_args.args[1]


@pytest.mark.parametrize("previous", [None, {}, ["A"], "x"])
def test_first_aws_run_with_no_previous_map_posts_nothing(previous):
    _, post, write = _run("aws", {"A": "arn:x/ps-1"}, previous)
    write.assert_called_once()
    post.assert_not_called()


def test_unchanged_aws_catalog_posts_nothing():
    _, post, _ = _run("aws", {"A": "arn:x/ps-1"}, {"A": "arn:x/ps-1"})
    post.assert_not_called()


def test_gov_alert_is_labelled_aws_govcloud_and_reads_the_gov_key():
    assert permission_config_key(get("aws-gov")) != permission_config_key(get("aws"))
    _, post, _ = _run("aws-gov", {"A": "arn:x/ps-1", "B": "arn:x/ps-2"}, {"A": "arn:x/ps-1"})
    text = post.call_args.args[1]
    assert text == format_role_catalog_alert("aws-gov", {}, ["B"])
    assert text.startswith("AWS GovCloud role catalog changed")


def test_excluded_isb_sets_never_appear_in_an_alert():
    _, post, _ = _run("aws", {"A": "arn:x/ps-1", "ISB-Foo": "arn:x/ps-9"}, {"A": "arn:x/ps-1"})
    post.assert_not_called()


def test_a_failed_post_never_fails_the_permission_set_stage(caplog):
    fetched = {"A": "arn:x/ps-1", "B": "arn:x/ps-2"}
    with caplog.at_level(logging.ERROR):
        result, post, _ = _run("aws", fetched, {"A": "arn:x/ps-1"}, post_effect=RuntimeError("boom"))
    assert result == fetched
    post.assert_called_once()
    assert "Role catalog alert" in caplog.text


def test_added_only_copy_is_exact():
    assert format_role_catalog_alert("alicloud", {}, ["X", "Y"]) == (
        "Alicloud role catalog changed: added X, Y. New roles are offered on every synced account at once; "
        'a rule whose permissions include "*" now covers them. Review the rules in the console.'
    )


def test_an_aws_diff_error_is_caught_and_the_map_still_returned(caplog):
    class BadArn:
        def rsplit(self, *a, **k):
            raise ValueError("bad arn")

    previous = {"Gone": BadArn(), "A": "arn:x/ps-1"}
    with caplog.at_level(logging.ERROR):
        result, post, write = _run("aws", {"A": "arn:x/ps-1"}, previous)
    assert result == {"A": "arn:x/ps-1"}
    write.assert_called_once()
    post.assert_not_called()
    assert "Role catalog alert exception provider=aws" in caplog.text
