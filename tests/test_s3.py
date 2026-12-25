import json

import pytest
from botocore.exceptions import ClientError

from scanner.checks.s3 import BPA_FLAGS, check_s3
from scanner.models import Severity
from scanner.policies import is_public

BUCKET = "test-bucket"
ALL_ON = {flag: True for flag in BPA_FLAGS}
ALL_OFF = {flag: False for flag in BPA_FLAGS}


def make_bucket(session, bpa=ALL_OFF, policy_action=None, acl=None):
    s3 = session.client("s3")
    s3.create_bucket(Bucket=BUCKET, ObjectOwnership="ObjectWriter")
    # Open the bucket first, then apply BPA, as BPA can reject public settings.
    s3.put_public_access_block(Bucket=BUCKET, PublicAccessBlockConfiguration=ALL_OFF)
    if policy_action:
        s3.put_bucket_policy(Bucket=BUCKET, Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": policy_action,
                "Resource": f"arn:aws:s3:::{BUCKET}/*",
            }],
        }))
    if acl:
        s3.put_bucket_acl(Bucket=BUCKET, ACL=acl)
    s3.put_public_access_block(Bucket=BUCKET, PublicAccessBlockConfiguration=bpa)


def scan(session):
    """Run the check and return {check_id: severity}, expecting no errors."""
    result = check_s3(session)
    assert result.errors == []
    return {f.check_id: f.severity for f in result.findings}


def test_no_buckets(session):
    assert scan(session) == {}


def test_locked_down_bucket_is_clean(session):
    make_bucket(session, bpa=ALL_ON)
    assert scan(session) == {}


def test_private_bucket_without_bpa_is_low(session):
    make_bucket(session)
    assert scan(session) == {"s3-block-public-access-off": Severity.LOW}


def test_bucket_with_no_bpa_configuration_is_low(session):
    make_bucket(session)
    session.client("s3").delete_public_access_block(Bucket=BUCKET)
    assert scan(session) == {"s3-block-public-access-off": Severity.LOW}


@pytest.mark.parametrize("action, severity", [
    ("s3:GetObject", Severity.HIGH),
    ("s3:PutObject", Severity.CRITICAL),
    ("s3:Delete*", Severity.CRITICAL),
    ("s3:*", Severity.CRITICAL),
])
def test_public_policy(session, action, severity):
    make_bucket(session, policy_action=action)
    assert scan(session) == {"s3-public-policy": severity}


@pytest.mark.parametrize("acl, severity", [
    ("public-read", Severity.HIGH),
    ("authenticated-read", Severity.HIGH),
])
def test_public_acl(session, acl, severity):
    make_bucket(session, acl=acl)
    assert scan(session) == {"s3-public-acl": severity}


def test_public_write_acl_is_critical(session):
    # Set as two grants, the way AWS returns "public-read-write". Moto drops the
    # WRITE grant when that canned ACL is used.
    make_bucket(session)
    s3 = session.client("s3")
    owner = s3.get_bucket_acl(Bucket=BUCKET)["Owner"]
    everyone = {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"}
    s3.put_bucket_acl(Bucket=BUCKET, AccessControlPolicy={
        "Owner": owner,
        "Grants": [
            {"Grantee": everyone, "Permission": "READ"},
            {"Grantee": everyone, "Permission": "WRITE"},
        ],
    })
    assert scan(session) == {"s3-public-acl": Severity.CRITICAL}


def test_bucket_bpa_overrides_public_policy_and_acl(session):
    make_bucket(session, bpa=ALL_ON, policy_action="s3:*", acl="public-read")
    assert scan(session) == {}


def test_account_bpa_protects_bucket(session):
    make_bucket(session, policy_action="s3:*")
    account_id = session.client("sts").get_caller_identity()["Account"]
    session.client("s3control").put_public_access_block(
        AccountId=account_id, PublicAccessBlockConfiguration=ALL_ON,
    )
    assert scan(session) == {}


def statement(**overrides):
    return {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", **overrides}


@pytest.mark.parametrize("stmt", [
    statement(),
    statement(Principal={"AWS": ["*"]}),
    statement(Condition={"StringLike": {"aws:Referer": "https://example.com/*"}}),
    statement(Condition={"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}}),
    statement(Condition={"StringLike": {"aws:PrincipalOrgID": "o-*"}}),
    statement(Condition={"StringEqualsIfExists": {"aws:SourceVpce": "vpce-1"}}),
    statement(Condition={"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/app"}}),
])
def test_statement_is_public(stmt):
    assert is_public(stmt)


@pytest.mark.parametrize("stmt", [
    statement(Effect="Deny"),
    statement(Principal={"AWS": "arn:aws:iam::111122223333:root"}),
    statement(Principal={"Service": "cloudfront.amazonaws.com"}),
    statement(Condition={"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}),
    statement(Condition={"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}}),
    statement(Condition={"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::111122223333:role/*"}}),
])
def test_statement_is_not_public(stmt):
    assert not is_public(stmt)


def test_unreadable_setting_is_reported_as_error(session, monkeypatch):
    """A bucket we are not allowed to read must not look safe."""
    make_bucket(session, bpa=ALL_ON)
    s3 = session.client("s3")

    def denied(**kwargs):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "GetBucketPolicy")

    monkeypatch.setattr(s3, "get_bucket_policy", denied)
    real_client = session.client
    monkeypatch.setattr(
        session, "client", lambda name: s3 if name == "s3" else real_client(name),
    )

    result = check_s3(session)
    assert len(result.errors) == 1
    assert "bucket policy" in result.errors[0]
