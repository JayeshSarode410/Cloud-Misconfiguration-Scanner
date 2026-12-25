"""Find S3 buckets that are, or could easily become, public.

A bucket can be made public in two ways: a bucket policy or an ACL. "Block Public
Access" (BPA) can override both, on the bucket or on the whole account, so a
public policy or ACL is only reported when BPA is not neutralising it.

Known limits: Deny statements and the ACLs of individual objects are not evaluated.
"""

import json
from fnmatch import fnmatchcase

from botocore.exceptions import BotoCoreError, ClientError

from scanner.models import CheckResult, Finding, Severity
from scanner.policies import as_list, is_public

BPA_FLAGS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)

# "AuthenticatedUsers" means anyone with any AWS account, so it is public too.
PUBLIC_GROUPS = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "anyone on the internet",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "anyone with an AWS account",
}

ACL_SEVERITY = {
    "FULL_CONTROL": Severity.CRITICAL,
    "WRITE": Severity.CRITICAL,
    "WRITE_ACP": Severity.CRITICAL,  # can grant themselves full control
    "READ": Severity.HIGH,
    "READ_ACP": Severity.MEDIUM,  # exposes the permission list, not the data
}

# Actions that let someone change data or take over the bucket.
WRITE_ACTIONS = [
    "s3:putobject",
    "s3:putobjectacl",
    "s3:deleteobject",
    "s3:deleteobjectversion",
    "s3:putbucketacl",
    "s3:putbucketpolicy",
    "s3:deletebucketpolicy",
    "s3:deletebucket",
    "s3:putbucketpublicaccessblock",
    "s3:putlifecycleconfiguration",
    "s3:putreplicationconfiguration",
]

def check_s3(session) -> CheckResult:
    """Check every bucket in the account behind this boto3 session."""
    result = CheckResult()
    s3 = session.client("s3")

    try:
        buckets = s3.list_buckets()["Buckets"]
    except (ClientError, BotoCoreError) as error:
        result.errors.append(f"S3: could not list buckets: {error}")
        return result

    if not buckets:
        return result

    account_bpa = _account_bpa(session, result)
    for bucket in buckets:
        _check_bucket(s3, bucket["Name"], account_bpa, result)
    return result


def _check_bucket(s3, name: str, account_bpa: dict, result: CheckResult) -> None:
    region = _read(
        lambda: s3.get_bucket_location(Bucket=name)["LocationConstraint"] or "us-east-1",
        None, None, f"{name}: region", result,
    ) or "unknown"
    bucket_bpa = _read(
        lambda: s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"],
        {}, "NoSuchPublicAccessBlockConfiguration", f"{name}: Block Public Access", result,
    )
    policy = _read(
        lambda: json.loads(s3.get_bucket_policy(Bucket=name)["Policy"]),
        {}, "NoSuchBucketPolicy", f"{name}: bucket policy", result,
    )
    grants = _read(
        lambda: s3.get_bucket_acl(Bucket=name)["Grants"],
        None, None, f"{name}: ACL", result,
    )

    # None means the setting could not be read; that is already in result.errors.
    bpa_known = bucket_bpa is not None
    # A protection applies if it is on for either the account or the bucket.
    bpa = {
        flag: bool(account_bpa.get(flag) or (bucket_bpa or {}).get(flag))
        for flag in BPA_FLAGS
    }

    findings = []
    if policy and not bpa["RestrictPublicBuckets"]:
        findings += _policy_findings(name, region, policy)
    if grants and not bpa["IgnorePublicAcls"]:
        findings += _acl_findings(name, region, grants)

    if not findings and bpa_known and not all(bpa.values()):
        missing = ", ".join(flag for flag in BPA_FLAGS if not bpa[flag])
        findings.append(Finding(
            check_id="s3-block-public-access-off",
            severity=Severity.LOW,
            service="S3",
            resource=name,
            region=region,
            title="Block Public Access is not fully enabled",
            description=(
                "No active public access was detected, but one mistake could "
                f"expose this bucket. Settings that are off: {missing}."
            ),
            remediation="Turn on all four Block Public Access settings for the bucket.",
        ))
    result.findings += findings


def _policy_findings(name: str, region: str, policy: dict) -> list[Finding]:
    public = [s for s in as_list(policy.get("Statement")) if is_public(s)]
    if not public:
        return []

    writable = any(_allows_write(s) for s in public)
    return [Finding(
        check_id="s3-public-policy",
        severity=Severity.CRITICAL if writable else Severity.HIGH,
        service="S3",
        resource=name,
        region=region,
        title=f"Bucket policy allows public {'write' if writable else 'read'} access",
        description=(
            "The bucket policy lets anyone on the internet "
            + ("change or delete data in this bucket." if writable
               else "use read-type actions on this bucket.")
        ),
        remediation=(
            "Remove the policy statements that allow Principal \"*\", or limit them to "
            "specific accounts or roles, then turn on Block Public Access."
        ),
    )]


def _acl_findings(name: str, region: str, grants: list[dict]) -> list[Finding]:
    public = [g for g in grants if g["Grantee"].get("URI") in PUBLIC_GROUPS]
    if not public:
        return []

    worst = max(public, key=lambda g: ACL_SEVERITY[g["Permission"]])
    details = "; ".join(
        f"{PUBLIC_GROUPS[g['Grantee']['URI']]} has {g['Permission']}" for g in public
    )
    return [Finding(
        check_id="s3-public-acl",
        severity=ACL_SEVERITY[worst["Permission"]],
        service="S3",
        resource=name,
        region=region,
        title="Bucket ACL grants public access",
        description=f"The bucket's access control list is public: {details}.",
        remediation=(
            "Disable ACLs by setting Object Ownership to \"Bucket owner enforced\", "
            "then turn on Block Public Access."
        ),
    )]


def _allows_write(statement: dict) -> bool:
    if "NotAction" in statement:
        excluded = [a.lower() for a in as_list(statement["NotAction"])]
        return any(
            not any(fnmatchcase(action, pattern) for pattern in excluded)
            for action in WRITE_ACTIONS
        )
    allowed = [a.lower() for a in as_list(statement.get("Action"))]
    return any(fnmatchcase(action, p) for action in WRITE_ACTIONS for p in allowed)


def _account_bpa(session, result: CheckResult) -> dict:
    def fetch():
        account_id = session.client("sts").get_caller_identity()["Account"]
        response = session.client("s3control").get_public_access_block(AccountId=account_id)
        return response["PublicAccessBlockConfiguration"]

    return _read(
        fetch, {}, "NoSuchPublicAccessBlockConfiguration",
        "account-level Block Public Access", result,
    ) or {}


def _read(fetch, default, missing_code, label: str, result: CheckResult):
    """Run one AWS read.

    Returns `default` when the setting simply does not exist (`missing_code`), or
    None, plus a recorded error, when it could not be read.
    """
    try:
        return fetch()
    except ClientError as error:
        if missing_code and error.response["Error"]["Code"] == missing_code:
            return default
        result.errors.append(f"S3: could not read {label}: {error}")
    except BotoCoreError as error:
        result.errors.append(f"S3: could not read {label}: {error}")
    return None
