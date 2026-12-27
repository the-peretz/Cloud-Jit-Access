from unittest import mock
from unittest.mock import patch

from src.services.dynamo import query_audit_events_for_date


@patch("src.services.dynamo._get_dynamodb")
def test_default_audit_query_is_oldest_first(mock_ddb):
    table = mock_ddb.return_value.Table.return_value
    table.query.return_value = {"Items": []}
    query_audit_events_for_date("2026-10-19")
    assert table.query.call_args.kwargs["ScanIndexForward"] is True


@patch("src.services.dynamo._get_dynamodb")
def test_newest_first_audit_query_is_descending(mock_ddb):
    table = mock.MagicMock()
    mock_ddb.return_value.Table.return_value = table
    table.query.return_value = {"Items": []}
    query_audit_events_for_date("2026-10-19", newest_first=True)
    assert table.query.call_args.kwargs["ScanIndexForward"] is False
