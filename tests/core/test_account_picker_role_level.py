"""The picker hides an account only when ALL its roles are permanent; a mixed account stays, minus that role."""

from src.core.account_picker import classify_rows, match_entries

FLAG_ENV = "FLAG_GRANTS_REFUSE_PERMANENT_ROLES"
TIMED = {"name": "ReadAccess", "time_limited": True, "duration_hours": 4}
PERMANENT = {"name": "Admin", "time_limited": False}


def _row(account_id, *roles):
    return {
        "cloud_provider": "aws",
        "account_id": account_id,
        "account_name": f"acct-{account_id}",
        "available_roles": list(roles),
    }


def _classified():
    return classify_rows(
        [
            _row("1", TIMED),
            _row("2", TIMED, PERMANENT),
            _row("3", PERMANENT),
            _row("4", PERMANENT, PERMANENT | {"name": "B"}),
        ],
        "aws",
    )


def test_only_all_permanent_accounts_are_marked():
    marked = {entry.account_id: entry.permanent for entry in _classified().entries}

    assert marked == {"1": False, "2": False, "3": True, "4": True}


def test_flag_on_hides_only_the_all_permanent_accounts():
    result = match_entries(_classified().entries, "", refuse_permanent=True)

    assert [entry.account_id for entry in result.entries] == ["1", "2"]
    assert result.permanent_excluded == 2


def test_flag_off_shows_every_account():
    result = match_entries(_classified().entries, "", refuse_permanent=False)

    assert [entry.account_id for entry in result.entries] == ["1", "2", "3", "4"]
