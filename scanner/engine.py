"""Runs every check and combines the results, worst first."""

from dataclasses import dataclass
from datetime import datetime, timezone

from scanner.checks.iam import check_iam
from scanner.checks.instances import check_instances
from scanner.checks.ports import check_ports
from scanner.checks.s3 import check_s3
from scanner.checks.snapshots import check_snapshots
from scanner.models import Finding, Severity

# To add a check, write it in scanner/checks/ and list it here.
CHECKS = [check_s3, check_iam, check_ports, check_instances, check_snapshots]


@dataclass
class ScanResult:
    mode: str  # "demo" or "aws"
    account_id: str
    started_at: str
    findings: list[Finding]
    errors: list[str]

    def counts(self) -> dict[str, int]:
        """Findings per severity, worst first, including zeros."""
        return {
            severity.name: sum(f.severity == severity for f in self.findings)
            for severity in sorted(Severity, reverse=True)
        }

    def to_dict(self) -> dict:
        return {
            "mode": self.mode,
            "account_id": self.account_id,
            "started_at": self.started_at,
            "counts": self.counts(),
            "findings": [finding.to_dict() for finding in self.findings],
            "errors": self.errors,
        }


def run_scan(session, account_id: str, mode: str) -> ScanResult:
    started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    findings, errors = [], []
    for check in CHECKS:
        try:
            result = check(session)
        except Exception as error:  # one broken check must not hide the others' results
            errors.append(f"{check.__name__} stopped unexpectedly: {error!r}")
            continue
        findings += result.findings
        errors += result.errors

    findings.sort(key=lambda f: (-f.severity, f.service, f.region, f.resource))
    # Several checks can hit the same problem, such as not being able to list regions.
    unique_errors = list(dict.fromkeys(errors))
    return ScanResult(mode, account_id, started_at, findings, unique_errors)
