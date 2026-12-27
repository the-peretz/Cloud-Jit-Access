"""The lane alerts name their lane from the catalog; rendered for Oracle they are the pre-rename ``oci_*`` copy."""

import pytest

from src.core.lanes import lane_alert_names
from src.services import ops_notify

# The exact ``oci_*`` OPERATOR_MESSAGES text at 96142ca6, before the lane-neutral rename.
OCI_COPY = {
    "lane_grant_pending": "An Oracle Cloud grant is still unconfirmed after automated checks. It keeps being re-ensured and its expiry schedule is kept. Operator review is required.",
    "lane_no_expiry": "An Oracle Cloud request reached reconciliation with no expiry, so no add was sent. Operator review is required.",
    "lane_adoption_refused": "An Oracle Cloud request stuck in processing lacks the safety metadata reconciliation needs and was not adopted. Operator review is required.",
    "lane_followup_skipped": "An Oracle Cloud follow-up remove was skipped because it could not prove nobody else holds the membership. Check the group membership; the admin DM has the request id.",
    "lane_followup_failed": "An Oracle Cloud follow-up remove could not be scheduled or failed, and it is not retried. Check the group membership; the admin DM has the request id.",
    "lane_second_pass_failed": "The Oracle Cloud de-provision second pass could not be scheduled for an offboarded user. Check the user's Oracle Cloud requests and revoke any that are still live.",
    "lane_second_pass_incomplete": "The Oracle Cloud de-provision second pass could not read every live request, so one may be unrevoked. Check the offboarded user's Oracle Cloud requests.",
    "lane_revoke_identity_unresolved": "An Oracle Cloud revoke could not resolve the user's identity and was not sent. Operator review is required; the admin DM has the request id.",
    "lane_email_unverified": "An Oracle Cloud grant was made for a user whose Oracle work email is not verified, so console sign-in will fail until it is verified. The admin DM has the request id.",
}


@pytest.mark.parametrize("reason", sorted(OCI_COPY))
def test_the_oracle_rendering_is_the_pre_rename_copy(reason):
    assert ops_notify._canned_message(reason, lane_alert_names("oci")) == OCI_COPY[reason]


def test_every_lane_alert_is_pinned():
    assert {key for key in ops_notify.OPERATOR_MESSAGES if key.startswith("lane_")} - {
        "lane_drift_found",
        "lane_drift_resolved",
        "lane_drift_not_running",
    } == set(OCI_COPY)


@pytest.mark.parametrize("provider", [None, "", "aws", "nope"])
def test_without_a_lane_no_other_clouds_name_is_used(provider):
    for reason in OCI_COPY:
        text = ops_notify._canned_message(reason, lane_alert_names(provider))
        assert "Oracle" not in text
        assert "{" not in text
        assert "cloud lane" in text.lower()
