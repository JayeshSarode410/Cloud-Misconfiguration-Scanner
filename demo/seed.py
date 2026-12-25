"""Fills the simulated AWS account with deliberate mistakes, plus some safe resources.

Only ever called with the simulated session created in scanner/aws_client.py.
"""

import json

from botocore.awsrequest import AWSResponse

BPA_ON = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}
BPA_OFF = {flag: False for flag in BPA_ON}


def seed(session) -> None:
    _seed_s3(session.client("s3"))
    _seed_iam(session.client("iam"))
    _seed_ports(session)
    _seed_instances(session)
    _seed_snapshots(session)


def fill_moto_gaps(session) -> None:
    """Answer the one AWS call the scanner needs that Moto does not support."""
    def sharing_allowed(**kwargs):
        return AWSResponse("", 200, {}, None), {"State": "unblocked"}

    session.events.register("before-call.ec2.GetSnapshotBlockPublicAccessState", sharing_allowed)


def _seed_s3(s3) -> None:
    # (bucket, Block Public Access, action allowed to everyone)
    buckets = [
        ("demo-customer-exports", BPA_OFF, "s3:GetObject"),
        ("demo-website-uploads", BPA_OFF, ["s3:GetObject", "s3:PutObject"]),
        ("demo-old-invoices", BPA_OFF, "s3:*"),
        ("demo-app-logs", BPA_OFF, None),
        ("demo-temp-files", BPA_OFF, None),
        ("demo-backups", BPA_ON, None),  # safe
    ]
    for name, bpa, public_action in buckets:
        s3.create_bucket(Bucket=name)
        s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration=bpa)
        if public_action:
            s3.put_bucket_policy(Bucket=name, Policy=_document(
                Principal="*", Action=public_action, Resource=f"arn:aws:s3:::{name}/*",
            ))

    # Buckets made public through an ACL instead of a policy: (bucket, who, permission)
    acl_buckets = [
        ("demo-public-reports", "AllUsers", "READ"),
        ("demo-partner-share", "AuthenticatedUsers", "READ"),
        ("demo-audit-archive", "AllUsers", "READ_ACP"),
    ]
    for name, group, permission in acl_buckets:
        s3.create_bucket(Bucket=name, ObjectOwnership="ObjectWriter")
        s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration=BPA_OFF)
        s3.put_bucket_acl(Bucket=name, AccessControlPolicy={
            "Owner": s3.get_bucket_acl(Bucket=name)["Owner"],
            "Grants": [{
                "Grantee": {
                    "Type": "Group",
                    "URI": f"http://acs.amazonaws.com/groups/global/{group}",
                },
                "Permission": permission,
            }],
        })


def _seed_iam(iam) -> None:
    ec2 = {"Service": "ec2.amazonaws.com"}
    build_server = {"AWS": "arn:aws:iam::111122223333:root"}
    roles = [
        ("demo-legacy-support", {"AWS": "*"}),
        ("demo-web-server", ec2),
        ("demo-ci-deploy", build_server),
        ("demo-cleanup-function", {"Service": "lambda.amazonaws.com"}),
        ("demo-data-pipeline", {"Service": "glue.amazonaws.com"}),
        ("demo-log-reader", ec2),  # safe
    ]
    for name, principal in roles:
        iam.create_role(RoleName=name, AssumeRolePolicyDocument=_document(
            Principal=principal, Action="sts:AssumeRole",
        ))

    admin = "arn:aws:iam::aws:policy/AdministratorAccess"
    iam.attach_role_policy(RoleName="demo-legacy-support", PolicyArn=admin)
    iam.attach_role_policy(RoleName="demo-web-server", PolicyArn=admin)
    full_access = _document(Action="*", Resource="*")
    iam.put_role_policy(
        RoleName="demo-ci-deploy", PolicyName="deploy-everything", PolicyDocument=full_access,
    )
    iam.put_role_policy(
        RoleName="demo-cleanup-function", PolicyName="cleanup", PolicyDocument=full_access,
    )
    # A custom policy whose name hides that it grants full admin access.
    custom = iam.create_policy(PolicyName="pipeline-basic", PolicyDocument=full_access)
    iam.attach_role_policy(RoleName="demo-data-pipeline", PolicyArn=custom["Policy"]["Arn"])
    iam.put_role_policy(
        RoleName="demo-log-reader", PolicyName="read-logs",
        PolicyDocument=_document(
            Action="s3:GetObject", Resource="arn:aws:s3:::demo-app-logs/*",
        ),
    )


def _seed_ports(session) -> None:
    # (region, group, first port, last port, allowed source); no ports means all traffic
    groups = [
        ("us-east-1", "demo-bastion", 22, 22, "0.0.0.0/0"),
        ("us-east-1", "demo-remote-desktop", 3389, 3389, "0.0.0.0/0"),
        ("us-east-1", "demo-website", 443, 443, "0.0.0.0/0"),  # safe: a public website
        ("ap-south-1", "demo-database", 3306, 3306, "0.0.0.0/0"),
        ("ap-south-1", "demo-cache", 6379, 6379, "::/0"),  # open over IPv6 only
        ("ap-south-1", "demo-office-ssh", 22, 22, "203.0.113.0/24"),  # safe: one network
        ("eu-west-1", "demo-legacy-server", None, None, "0.0.0.0/0"),
        ("eu-west-1", "demo-test-app", 8080, 8080, "0.0.0.0/0"),
        ("us-west-2", "demo-dev-servers", 3000, 3010, "0.0.0.0/0"),
    ]
    for region, name, first, last, source in groups:
        ec2 = session.client("ec2", region_name=region)
        vpc_id = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
        group = ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc_id)
        if first is None:
            rule = {"IpProtocol": "-1"}
        else:
            rule = {"IpProtocol": "tcp", "FromPort": first, "ToPort": last}
        if ":" in source:
            rule["Ipv6Ranges"] = [{"CidrIpv6": source}]
        else:
            rule["IpRanges"] = [{"CidrIp": source}]
        ec2.authorize_security_group_ingress(GroupId=group["GroupId"], IpPermissions=[rule])


def _seed_instances(session) -> None:
    iam = session.client("iam")
    iam.create_instance_profile(InstanceProfileName="demo-web-server")
    iam.add_role_to_instance_profile(
        InstanceProfileName="demo-web-server", RoleName="demo-web-server",
    )
    with_role = {"IamInstanceProfile": {"Name": "demo-web-server"}}
    # (region, instance, IMDS tokens, other settings)
    instances = [
        ("us-east-1", "demo-old-web-app", "optional", with_role),
        ("eu-west-1", "demo-batch-worker", "optional", {}),
        ("us-east-1", "demo-new-web-app", "required", with_role),  # safe: IMDSv2 only
    ]
    for region, name, tokens, settings in instances:
        session.client("ec2", region_name=region).run_instances(
            ImageId="ami-12345678", InstanceType="t3.micro", MinCount=1, MaxCount=1,
            MetadataOptions={"HttpTokens": tokens, "HttpEndpoint": "enabled"},
            TagSpecifications=[_name_tag("instance", name)],
            **settings,
        )


def _seed_snapshots(session) -> None:
    ec2 = session.client("ec2")
    volume = ec2.create_volume(Size=50, AvailabilityZone="us-east-1a")
    for name, public in [("demo-database-backup", True), ("demo-private-backup", False)]:
        snapshot = ec2.create_snapshot(
            VolumeId=volume["VolumeId"], TagSpecifications=[_name_tag("snapshot", name)],
        )
        if public:
            ec2.modify_snapshot_attribute(
                SnapshotId=snapshot["SnapshotId"], Attribute="createVolumePermission",
                OperationType="add", GroupNames=["all"],
            )


def _name_tag(resource_type: str, name: str) -> dict:
    return {"ResourceType": resource_type, "Tags": [{"Key": "Name", "Value": name}]}


def _document(**statement) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", **statement}],
    })
