import pytest
from botocore.exceptions import ClientError

from scanner.checks import instances
from scanner.checks.instances import check_instances
from scanner.models import Severity


def launch(session, tokens="optional", endpoint="enabled", role=False, region="us-east-1"):
    settings = {}
    if role:
        session.client("iam").create_instance_profile(InstanceProfileName="web")
        settings["IamInstanceProfile"] = {"Name": "web"}
    ec2 = session.client("ec2", region_name=region)
    response = ec2.run_instances(
        ImageId="ami-12345678", MinCount=1, MaxCount=1,
        MetadataOptions={"HttpTokens": tokens, "HttpEndpoint": endpoint}, **settings,
    )
    return response["Instances"][0]["InstanceId"]


def scan(session):
    """Scan one region only; test_all_regions_are_checked covers them all."""
    result = instances._check_region("us-east-1", session.client("ec2"))
    assert result.errors == []
    return [(f.resource, f.severity) for f in result.findings]


@pytest.mark.parametrize("role, severity", [(True, Severity.HIGH), (False, Severity.MEDIUM)])
def test_imdsv1_is_reported(session, role, severity):
    instance = launch(session, role=role)
    assert scan(session) == [(instance, severity)]


@pytest.mark.parametrize("settings", [{"tokens": "required"}, {"endpoint": "disabled"}])
def test_safe_metadata_settings_are_not_reported(session, settings):
    launch(session, role=True, **settings)
    assert scan(session) == []


def test_terminated_instances_are_ignored_but_stopped_ones_are_not(session):
    ec2 = session.client("ec2")
    terminated, stopped = launch(session), launch(session)
    ec2.terminate_instances(InstanceIds=[terminated])
    ec2.stop_instances(InstanceIds=[stopped])
    assert scan(session) == [(stopped, Severity.MEDIUM)]


def test_all_regions_are_checked(session):
    launch(session, region="ap-south-1")
    result = check_instances(session)
    assert result.errors == []
    assert [f.region for f in result.findings] == ["ap-south-1"]


def test_unreadable_region_is_reported_as_error():
    class DeniedClient:
        def get_paginator(self, name):
            raise ClientError({"Error": {"Code": "UnauthorizedOperation"}}, name)

    result = instances._check_region("eu-west-1", DeniedClient())
    assert result.findings == []
    assert "eu-west-1" in result.errors[0]
