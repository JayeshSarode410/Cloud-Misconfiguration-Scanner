"""Shared data types: every check returns its results in this format."""

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """Higher number = more serious, so findings can be sorted by severity."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True)
class Finding:
    """One misconfiguration found on one AWS resource."""

    check_id: str
    severity: Severity
    service: str
    resource: str
    title: str
    description: str
    remediation: str
    region: str = "global"

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "severity": self.severity.name,
            "service": self.service,
            "resource": self.resource,
            "region": self.region,
            "title": self.title,
            "description": self.description,
            "remediation": self.remediation,
        }


@dataclass
class CheckResult:
    """What a check returns.

    `errors` lists anything the check could not read. Without it, a resource we
    were denied access to would look the same as a safe one.
    """

    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
