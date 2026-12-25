"""Helpers for reading AWS policy documents, shared by the S3 and IAM checks."""

import ipaddress

# Conditions that limit a "*" principal to known callers. Others, such as
# aws:Referer, are easily faked and do not make a policy private.
ARN_KEYS = {"aws:sourcearn", "aws:principalarn", "s3:dataaccesspointarn"}
FIXED_VALUE_KEYS = {
    "aws:sourcevpc",
    "aws:sourcevpce",
    "aws:sourceaccount",
    "aws:sourceowner",
    "aws:principalorgid",
    "aws:principalaccount",
    "s3:dataaccesspointaccount",
}
RESTRICTIVE_OPERATORS = {
    "stringequals",
    "stringequalsignorecase",
    "stringlike",
    "arnequals",
    "arnlike",
    "ipaddress",
}


def is_public(statement: dict) -> bool:
    """True if this statement allows access to anyone, not just known callers."""
    if statement.get("Effect") != "Allow":
        return False
    principal = statement.get("Principal")
    if isinstance(principal, dict):
        principal = principal.get("AWS")
    # Allow + NotPrincipal means "everyone except", which is still public.
    open_to_all = "*" in as_list(principal) or "NotPrincipal" in statement
    return open_to_all and not _is_restricted(statement.get("Condition", {}))


def _is_restricted(conditions: dict) -> bool:
    """True if at least one condition limits access to specific callers."""
    for operator, keys in conditions.items():
        # Drops "ForAnyValue:". "ForAllValues:" and "...IfExists" stay unmatched on
        # purpose: they also pass when the key is missing from the request.
        operator = operator.lower().removeprefix("foranyvalue:")
        if operator not in RESTRICTIVE_OPERATORS:
            continue
        for key, values in keys.items():
            values = as_list(values)
            if values and all(_is_specific(key.lower(), str(v)) for v in values):
                return True
    return False


def _is_specific(key: str, value: str) -> bool:
    if key == "aws:sourceip":
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return False
        # AWS also treats ranges wider than these as public.
        return network.prefixlen >= (8 if network.version == 4 else 32)
    if key in ARN_KEYS:
        # arn:partition:service:region:account:resource - the account must be fixed.
        parts = value.split(":", 5)
        if len(parts) < 6 or "*" in parts[4] or "?" in parts[4]:
            return False
        # S3 ARNs have no account, so there the bucket name must be fixed instead.
        return bool(parts[4]) or not ("*" in parts[5] or "?" in parts[5])
    return key in FIXED_VALUE_KEYS and "*" not in value and "?" not in value


def as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]
