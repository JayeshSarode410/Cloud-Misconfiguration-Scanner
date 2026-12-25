"""Find IAM roles with full administrator access.

Known limits: Deny statements and permissions boundaries, which can reduce what a
role can really do, are not evaluated. IAM users and groups are not checked.
"""

import json

from botocore.exceptions import BotoCoreError, ClientError

from scanner.models import CheckResult, Finding, Severity
from scanner.policies import as_list, is_public

ADMIN_POLICY_SUFFIX = ":iam::aws:policy/AdministratorAccess"


def check_iam(session) -> CheckResult:
    """Check every IAM role in the account behind this boto3 session."""
    result = CheckResult()
    roles, custom_policies = [], {}
    try:
        # One call returns roles together with their policies and trust policies.
        pages = session.client("iam").get_paginator(
            "get_account_authorization_details"
        ).paginate(Filter=["Role", "LocalManagedPolicy"])
        for page in pages:
            roles += page["RoleDetailList"]
            for policy in page["Policies"]:
                custom_policies[policy["Arn"]] = policy
    except (ClientError, BotoCoreError) as error:
        result.errors.append(f"IAM: could not read roles and policies: {error}")
        return result

    for role in roles:
        # AWS creates and manages service-linked roles; they cannot be edited.
        if role["Path"].startswith("/aws-service-role/"):
            continue
        admin_policies = _admin_policies(role, custom_policies)
        if admin_policies:
            result.findings.append(_finding(role, admin_policies))
    return result


def _admin_policies(role: dict, custom_policies: dict) -> list[str]:
    """Names of the role's policies that grant full admin access."""
    names = []
    for attached in role["AttachedManagedPolicies"]:
        arn = attached["PolicyArn"]
        if arn.endswith(ADMIN_POLICY_SUFFIX):
            names.append(attached["PolicyName"])
        elif arn in custom_policies:
            active = [v for v in custom_policies[arn]["PolicyVersionList"] if v["IsDefaultVersion"]]
            if any(_is_admin_policy(version["Document"]) for version in active):
                names.append(attached["PolicyName"])
    for inline in role["RolePolicyList"]:
        if _is_admin_policy(inline["PolicyDocument"]):
            names.append(f"{inline['PolicyName']} (inline)")
    return names


def _is_admin_policy(document) -> bool:
    return any(
        statement.get("Effect") == "Allow"
        and any(action in ("*", "*:*") for action in as_list(statement.get("Action")))
        and "*" in as_list(statement.get("Resource"))
        and not statement.get("Condition")
        for statement in _statements(document)
    )


def _finding(role: dict, admin_policies: list[str]) -> Finding:
    trust = [
        s for s in _statements(role["AssumeRolePolicyDocument"]) if s.get("Effect") == "Allow"
    ]
    anyone = any(is_public(statement) for statement in trust)
    policies = ", ".join(admin_policies)

    if anyone:
        title = "Admin role can be assumed by anyone"
        who = "Its trust policy lets any AWS account assume it, which hands over this account."
        fix = "Immediately limit the trust policy to the specific accounts or services that need it. "
    else:
        title = "Role has full administrator access"
        who = (
            f"It can be assumed by: {_describe_principals(trust)}. If any of them is "
            "compromised, so is the whole account."
        )
        fix = ""
    return Finding(
        check_id="iam-public-admin-role" if anyone else "iam-admin-role",
        severity=Severity.CRITICAL if anyone else Severity.HIGH,
        service="IAM",
        resource=role["RoleName"],
        title=title,
        description=f"This role can do anything in the account, through: {policies}. {who}",
        remediation=fix + (
            "Replace the admin policy with one that allows only the actions the role uses. "
            "IAM Access Analyzer can generate it from the role's past activity."
        ),
    )


def _describe_principals(trust: list[dict]) -> str:
    names = []
    for statement in trust:
        principal = statement.get("Principal", {})
        if isinstance(principal, dict):
            for values in principal.values():
                names += [str(value) for value in as_list(values)]
        else:
            names.append(f"{principal} (with conditions)")
    return ", ".join(dict.fromkeys(names)) or "nobody"


def _statements(document) -> list[dict]:
    if isinstance(document, str):
        document = json.loads(document)
    return as_list(document.get("Statement"))
