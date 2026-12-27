from unittest.mock import patch

from src.handlers import commands
from src.services.notifications import format_provider_name
from src.services.providers import get_provider


def _options():
    return commands.system_options()


def test_slack_system_options_are_the_base_three():
    options = _options()
    assert [option["value"] for option in options] == ["tencent", "alicloud", "aws"]
    assert [option["text"]["text"] for option in options] == ["Tencent Cloud", "Alicloud", "AWS"]


def test_display_names_are_base():
    assert [format_provider_name(provider) for provider in ("tencent", "alicloud", "aws")] == [
        "Tencent Cloud",
        "Alicloud",
        "AWS",
    ]


def test_user_not_found_text_names_aws():
    with patch("src.services.providers.aws.get_user_id", return_value=None):
        result = get_provider("aws").prepare_role_assignment("x@y", "1", "R")
    assert result["error"] == "User x@y not found in AWS Identity Center."
