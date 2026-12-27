from pathlib import Path


def test_submission_redrive_scheduler_targets_main_live_alias_every_five_minutes():
    scheduler = (Path(__file__).parents[1] / "infrastructure" / "terraform" / "scheduler.tf").read_text()

    assert 'resource "aws_scheduler_schedule" "redrive_submissions"' in scheduler
    resource = scheduler.split(
        'resource "aws_scheduler_schedule" "redrive_submissions"',
        1,
    )[1]
    assert "group_name = aws_scheduler_schedule_group.main.name" in resource
    assert 'schedule_expression = "rate(5 minutes)"' in resource
    assert "arn      = aws_lambda_alias.main_live.arn" in resource
    assert "role_arn = aws_iam_role.scheduler_role.arn" in resource
    assert 'input    = jsonencode({ action = "redrive_submissions" })' in resource


def test_access_requests_has_submission_delivery_status_index():
    dynamodb = (Path(__file__).parents[1] / "infrastructure" / "terraform" / "dynamodb.tf").read_text()

    access_requests = dynamodb.split(
        'resource "aws_dynamodb_table" "access_requests"',
        1,
    )[1].split('resource "aws_dynamodb_table" "config"', 1)[0]
    assert 'name = "submission_delivery_status"' in access_requests
    assert 'name            = "submission-delivery-status-index"' in access_requests
    assert 'hash_key        = "submission_delivery_status"' in access_requests
    assert 'projection_type = "ALL"' in access_requests
