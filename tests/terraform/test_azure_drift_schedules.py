from pathlib import Path


def test_drift_schedules_exist_only_with_their_flag():
    text = Path("infrastructure/terraform/scheduler.tf").read_text()
    for tenant in ("primary", "dev", "research"):
        block = text.split(f'resource "aws_scheduler_schedule" "azure_{tenant}_drift_report" {{')[1].split("\n}")[0]
        assert f"count = var.flag_provider_azure_{tenant} ? 1 : 0" in block
        assert '"rate(10 minutes)"' in block
        assert "aws_lambda_alias.revoke_live.arn" in block
        assert f'action = "lane_drift_report", provider = "azure-{tenant}"' in block
