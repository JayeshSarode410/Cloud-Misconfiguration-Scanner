"""Runs a check in every region enabled for the account."""

from concurrent.futures import ThreadPoolExecutor
from typing import Callable

from botocore.exceptions import BotoCoreError, ClientError

from scanner.models import CheckResult


def check_all_regions(session, check_region: Callable[[str, object], CheckResult]) -> CheckResult:
    """Call check_region(region, ec2_client) for each region and combine the results."""
    result = CheckResult()
    home_region = session.region_name or "us-east-1"
    try:
        response = session.client("ec2", region_name=home_region).describe_regions()
    except (ClientError, BotoCoreError) as error:
        result.errors.append(f"EC2: could not list regions: {error}")
        return result

    regions = sorted(region["RegionName"] for region in response["Regions"])
    # Creating clients is not thread-safe, but using them is.
    clients = [session.client("ec2", region_name=region) for region in regions]
    with ThreadPoolExecutor(max_workers=8) as pool:
        for region_result in pool.map(check_region, regions, clients):
            result.findings += region_result.findings
            result.errors += region_result.errors
    return result


def name_and_id(resource: dict, resource_id: str) -> str:
    """The resource's Name tag, if it has one, followed by its ID."""
    tags = {tag["Key"]: tag["Value"] for tag in resource.get("Tags", [])}
    return f"{tags['Name']} ({resource_id})" if tags.get("Name") else resource_id
