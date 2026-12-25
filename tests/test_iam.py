import json

import pytest
from botocore.exceptions import ClientError

from scanner.checks.iam import check_iam
from scanner.models import Severity

ADMIN = {"Effect": "Allow", "Action": "*", "Resource": "*"}
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
EC2 = {"Service": "ec2.amazonaws.com"}


def document(statement):
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]})


def make_role(session, principal=EC2, condition=None, inline=None, path="/"):
    iam = session.client("iam")
    trust = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}
    if condition:
        trust["Condition"] = condition
    iam.create_role(RoleName="test", Path=path, AssumeRolePolicyDocument=document(trust))
    if inline:
        iam.put_role_policy(RoleName="test", PolicyName="inline", PolicyDocument=document(inline))
    return iam


def scan(session):
    result = check_iam(session)
    assert result.errors == []
    return {f.resource: f.severity for f in result.findings}


def test_aws_managed_admin_policy(session):
    make_role(session).attach_role_policy(RoleName="test", PolicyArn=ADMIN_ARN)
    assert scan(session) == {"test": Severity.HIGH}


def test_inline_admin_policy(session):
    make_role(session, inline=ADMIN)
    assert scan(session) == {"test": Severity.HIGH}


def test_custom_policy_uses_its_active_version(session):
    iam = make_role(session)
    arn = iam.create_policy(PolicyName="custom", PolicyDocument=document(ADMIN))["Policy"]["Arn"]
    iam.attach_role_policy(RoleName="test", PolicyArn=arn)
    assert scan(session) == {"test": Severity.HIGH}

    safe = {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}
    iam.create_policy_version(PolicyArn=arn, PolicyDocument=document(safe), SetAsDefault=True)
    assert scan(session) == {}


def test_admin_role_anyone_can_assume_is_critical(session):
    make_role(session, principal={"AWS": "*"}, inline=ADMIN)
    assert scan(session) == {"test": Severity.CRITICAL}


def test_admin_role_limited_to_an_organisation_is_high(session):
    condition = {"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}}
    make_role(session, principal={"AWS": "*"}, condition=condition, inline=ADMIN)
    assert scan(session) == {"test": Severity.HIGH}


@pytest.mark.parametrize("statement", [
    {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
    {"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::one-bucket"},
    {"Effect": "Deny", "Action": "*", "Resource": "*"},
])
def test_limited_roles_are_not_reported(session, statement):
    make_role(session, inline=statement)
    assert scan(session) == {}


def test_access_denied_is_reported_as_error(session, monkeypatch):
    class DeniedClient:
        def get_paginator(self, name):
            raise ClientError({"Error": {"Code": "AccessDenied"}}, name)

    monkeypatch.setattr(session, "client", lambda name: DeniedClient())
    result = check_iam(session)
    assert result.findings == []
    assert len(result.errors) == 1
