import pytest
from botocore.exceptions import ClientError

from scanner.checks import ports
from scanner.checks.ports import check_ports
from scanner.models import Severity


def open_port(session, first, last=None, protocol="tcp", cidr="0.0.0.0/0", region="us-east-1"):
    ec2 = session.client("ec2", region_name=region)
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    group = ec2.create_security_group(GroupName="test", Description="test", VpcId=vpc)["GroupId"]
    rule = {"IpProtocol": protocol}
    if protocol != "-1":
        rule |= {"FromPort": first, "ToPort": first if last is None else last}
    if ":" in cidr:
        rule["Ipv6Ranges"] = [{"CidrIpv6": cidr}]
    else:
        rule["IpRanges"] = [{"CidrIp": cidr}]
    ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=[rule])
    return group


def scan(session):
    """Scan one region only; test_other_regions_are_checked covers them all."""
    result = ports._check_region("us-east-1", session.client("ec2"))
    assert result.errors == []
    return result.findings


@pytest.mark.parametrize("kwargs, severity", [
    ({"first": 22}, Severity.HIGH),
    ({"first": 22, "cidr": "::/0"}, Severity.HIGH),
    ({"first": 22, "cidr": "0.0.0.0/1"}, Severity.HIGH),
    ({"first": 3000, "last": 4000}, Severity.HIGH),  # range includes MySQL and RDP
    ({"first": None, "protocol": "-1"}, Severity.HIGH),
    ({"first": 8080}, Severity.MEDIUM),
    ({"first": 80, "last": 90}, Severity.MEDIUM),
])
def test_open_ports_are_reported(session, kwargs, severity):
    group = open_port(session, **kwargs)
    findings = scan(session)
    assert [(f.resource, f.severity) for f in findings] == [(f"test ({group})", severity)]


@pytest.mark.parametrize("kwargs", [
    {"first": 443},
    {"first": 80},
    {"first": 22, "cidr": "10.0.0.0/8"},
    {"first": 22, "cidr": "203.0.113.7/32"},
    {"first": -1, "protocol": "icmp"},
])
def test_acceptable_rules_are_not_reported(session, kwargs):
    open_port(session, **kwargs)
    assert scan(session) == []


def test_other_regions_are_checked(session):
    open_port(session, 22, region="ap-south-1")
    result = check_ports(session)
    assert result.errors == []
    assert [f.region for f in result.findings] == ["ap-south-1"]


def test_unreadable_region_is_reported_as_error():
    class DeniedClient:
        def get_paginator(self, name):
            raise ClientError({"Error": {"Code": "UnauthorizedOperation"}}, name)

    result = ports._check_region("eu-west-1", DeniedClient())
    assert result.findings == []
    assert "eu-west-1" in result.errors[0]
