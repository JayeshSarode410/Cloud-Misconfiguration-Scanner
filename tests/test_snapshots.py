from botocore.awsrequest import AWSResponse
from botocore.exceptions import ClientError

from scanner.checks import snapshots
from scanner.checks.snapshots import check_snapshots
from scanner.models import Severity

STATE_CALL = "before-call.ec2.GetSnapshotBlockPublicAccessState"


def make_snapshot(session, group=None, account=None, region="us-east-1"):
    ec2 = session.client("ec2", region_name=region)
    volume = ec2.create_volume(Size=1, AvailabilityZone=f"{region}a")["VolumeId"]
    snapshot = ec2.create_snapshot(VolumeId=volume)["SnapshotId"]
    share = {"SnapshotId": snapshot, "Attribute": "createVolumePermission", "OperationType": "add"}
    if group:
        ec2.modify_snapshot_attribute(GroupNames=[group], **share)
    if account:
        ec2.modify_snapshot_attribute(UserIds=[account], **share)
    return snapshot


def scan(session):
    """Scan one region only; test_all_regions_are_checked covers them all."""
    return snapshots._check_region("us-east-1", session.client("ec2"))


def test_public_snapshot_is_reported(session):
    public = make_snapshot(session, group="all")
    make_snapshot(session)
    result = scan(session)
    assert result.errors == []
    assert [(f.resource, f.severity) for f in result.findings] == [(public, Severity.HIGH)]


def test_private_and_account_shared_snapshots_are_not_reported(session):
    make_snapshot(session)
    make_snapshot(session, account="111122223333")
    result = scan(session)
    assert (result.findings, result.errors) == ([], [])


def set_sharing_state(session, state):
    session.events.register_first(
        STATE_CALL, lambda **kwargs: (AWSResponse("", 200, {}, None), {"State": state}),
    )


def test_block_all_sharing_makes_snapshots_private(session):
    make_snapshot(session, group="all")
    set_sharing_state(session, "block-all-sharing")
    assert scan(session).findings == []


def test_block_new_sharing_leaves_existing_snapshots_public(session):
    make_snapshot(session, group="all")
    set_sharing_state(session, "block-new-sharing")
    assert len(scan(session).findings) == 1


def test_unreadable_sharing_state_still_reports_the_snapshot(session):
    def denied(**kwargs):
        raise ClientError({"Error": {"Code": "UnauthorizedOperation"}}, "GetState")

    make_snapshot(session, group="all")
    session.events.register_first(STATE_CALL, denied)
    result = scan(session)
    assert len(result.findings) == 1
    assert "Block Public Access" in result.errors[0]


def test_all_regions_are_checked(session):
    make_snapshot(session, group="all", region="ap-south-1")
    result = check_snapshots(session)
    assert result.errors == []
    assert [f.region for f in result.findings] == ["ap-south-1"]
