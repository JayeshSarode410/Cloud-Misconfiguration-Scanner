"""Find EC2 instances that still accept IMDSv1.

The instance metadata service hands out the credentials of the instance's IAM role.
Version 1 answers any simple request, so a web app that can be tricked into fetching a
URL (SSRF) can leak them. Version 2 requires a token first, which stops most such attacks.

Known limit: launch templates, which decide the setting for future instances, are not
checked.
"""

from botocore.exceptions import BotoCoreError, ClientError

from scanner.models import CheckResult, Finding, Severity
from scanner.regions import check_all_regions, name_and_id


def check_instances(session) -> CheckResult:
    return check_all_regions(session, _check_region)


def _check_region(region: str, ec2) -> CheckResult:
    result = CheckResult()
    try:
        for page in ec2.get_paginator("describe_instances").paginate():
            for reservation in page["Reservations"]:
                for instance in reservation["Instances"]:
                    if _allows_imdsv1(instance):
                        result.findings.append(_finding(region, instance))
    except (ClientError, BotoCoreError) as error:
        result.errors.append(f"EC2: could not read instances in {region}: {error}")
    return result


def _allows_imdsv1(instance: dict) -> bool:
    if instance["State"]["Name"] in ("shutting-down", "terminated"):
        return False
    options = instance.get("MetadataOptions", {})
    return options.get("HttpEndpoint") == "enabled" and options.get("HttpTokens") == "optional"


def _finding(region: str, instance: dict) -> Finding:
    profile = instance.get("IamInstanceProfile")
    if profile:
        profile_name = profile["Arn"].rsplit("/", 1)[-1]
        impact = (
            f"This instance has an IAM role (instance profile \"{profile_name}\"), so an attacker "
            "who tricks an app on it into fetching a URL could steal that role's credentials."
        )
    else:
        impact = (
            "This instance has no IAM role, so there are no role credentials to steal now, but "
            "adding a role later would expose them."
        )
    return Finding(
        check_id="ec2-imdsv1-allowed",
        severity=Severity.HIGH if profile else Severity.MEDIUM,
        service="EC2",
        resource=name_and_id(instance, instance["InstanceId"]),
        region=region,
        title="Instance allows IMDSv1",
        description=(
            f"The older instance metadata service answers requests without a token. {impact}"
        ),
        remediation=(
            "Check that the software on the instance supports IMDSv2, then set the instance's "
            "metadata option HttpTokens to \"required\"."
        ),
    )
