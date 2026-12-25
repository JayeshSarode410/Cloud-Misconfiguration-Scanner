"""Find EBS snapshots (disk backups) that any AWS account can copy."""

from botocore.exceptions import BotoCoreError, ClientError

from scanner.models import CheckResult, Finding, Severity
from scanner.regions import check_all_regions, name_and_id


def check_snapshots(session) -> CheckResult:
    return check_all_regions(session, _check_region)


def _check_region(region: str, ec2) -> CheckResult:
    result = CheckResult()
    try:
        # Ask AWS for this account's public snapshots only, then confirm each one.
        pages = ec2.get_paginator("describe_snapshots").paginate(
            OwnerIds=["self"], RestorableByUserIds=["all"],
        )
        public = [
            snapshot for page in pages for snapshot in page["Snapshots"]
            if _is_shared_with_everyone(ec2, snapshot["SnapshotId"])
        ]
    except (ClientError, BotoCoreError) as error:
        result.errors.append(f"EC2: could not read snapshots in {region}: {error}")
        return result

    if public and not _sharing_is_blocked(region, ec2, result):
        result.findings += [_finding(region, snapshot) for snapshot in public]
    return result


def _is_shared_with_everyone(ec2, snapshot_id: str) -> bool:
    response = ec2.describe_snapshot_attribute(
        SnapshotId=snapshot_id, Attribute="createVolumePermission",
    )
    return any(p.get("Group") == "all" for p in response["CreateVolumePermissions"])


def _sharing_is_blocked(region: str, ec2, result: CheckResult) -> bool:
    """True if the region overrides public sharing.

    AWS then treats the snapshots as private, although they are still listed as public.
    The other blocking mode, "block-new-sharing", leaves existing ones public.
    """
    try:
        return ec2.get_snapshot_block_public_access_state()["State"] == "block-all-sharing"
    except (ClientError, BotoCoreError) as error:
        result.errors.append(
            f"EC2: could not read snapshot Block Public Access in {region}: {error}"
        )
        return False


def _finding(region: str, snapshot: dict) -> Finding:
    return Finding(
        check_id="ec2-public-snapshot",
        severity=Severity.HIGH,
        service="EC2",
        resource=name_and_id(snapshot, snapshot["SnapshotId"]),
        region=region,
        title="Disk snapshot is public",
        description=(
            f"Anyone with an AWS account can copy this {snapshot['VolumeSize']} GiB disk backup "
            "and read everything on it, including any deleted files, passwords or keys."
        ),
        remediation=(
            "Make the snapshot private and turn on Block Public Access for EBS snapshots in this "
            "region. Replace any passwords or keys stored on the disk, as they may already have "
            "been copied."
        ),
    )
