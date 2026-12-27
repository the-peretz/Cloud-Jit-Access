from pathlib import Path


TERRAFORM = Path(__file__).parents[1] / "infrastructure" / "terraform"


def test_grant_redrive_has_its_own_five_minute_live_alias_schedule():
    scheduler = (TERRAFORM / "scheduler.tf").read_text()

    assert 'resource "aws_scheduler_schedule" "redrive_grants"' in scheduler
    resource = scheduler.split(
        'resource "aws_scheduler_schedule" "redrive_grants"',
        1,
    )[1]
    assert "group_name = aws_scheduler_schedule_group.main.name" in resource
    assert 'schedule_expression = "rate(5 minutes)"' in resource
    assert "arn      = aws_lambda_alias.main_live.arn" in resource
    assert "role_arn = aws_iam_role.scheduler_role.arn" in resource
    assert 'input    = jsonencode({ action = "redrive_grants" })' in resource


def test_grant_redrive_uses_existing_status_index_and_least_privilege_resources():
    dynamodb = (TERRAFORM / "dynamodb.tf").read_text()
    iam = (TERRAFORM / "iam.tf").read_text()

    access_requests = dynamodb.split(
        'resource "aws_dynamodb_table" "access_requests"',
        1,
    )[1].split('resource "aws_dynamodb_table" "config"', 1)[0]
    assert 'name            = "status-index"' in access_requests
    assert 'hash_key        = "status"' in access_requests
    assert '"dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan"' in iam
    assert '"${aws_dynamodb_table.access_requests.arn}/index/*"' in iam
    assert "aws_dynamodb_table.config.arn" in iam
    scheduler_policy = iam.split(
        'resource "aws_iam_role_policy" "scheduler_policy"',
        1,
    )[1]
    assert 'Action = ["lambda:InvokeFunction"]' in scheduler_policy
    assert "aws_lambda_alias.main_live.arn" in scheduler_policy
