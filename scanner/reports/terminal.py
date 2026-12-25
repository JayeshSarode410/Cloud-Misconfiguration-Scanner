"""Prints a scan as a table in the terminal."""

from rich.console import Console
from rich.table import Table
from rich.text import Text

from scanner.engine import ScanResult
from scanner.models import Severity

COLORS = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
}


def print_report(result: ScanResult, console: Console) -> None:
    # Text objects are used throughout because resource names come from the scanned
    # account, and plain strings would have their [brackets] read as formatting.
    source = "Simulated demo account" if result.mode == "demo" else f"AWS account {result.account_id}"
    console.print(Text(f"\n{source}, scanned {result.started_at}", style="bold"))

    if result.findings:
        table = Table(show_lines=True)
        table.add_column("Severity", no_wrap=True)
        table.add_column("Resource", overflow="fold")
        table.add_column("Problem and fix", overflow="fold", ratio=1)
        for finding in result.findings:
            table.add_row(
                Text(finding.severity.name, style=COLORS[finding.severity]),
                Text(f"{finding.resource}\n{finding.service}, {finding.region}"),
                Text.assemble(
                    (finding.title, "bold"), "\n", finding.description,
                    ("\nFix: ", "bold green"), finding.remediation,
                ),
            )
        console.print(table)
    elif not result.errors:
        console.print("No problems found.", style="green")

    counts = ", ".join(f"{count} {name.lower()}" for name, count in result.counts().items())
    console.print(Text(f"{len(result.findings)} findings: {counts}", style="bold"))

    if result.errors:
        console.print("\nIncomplete scan. These could not be checked:", style="bold yellow")
        for error in result.errors:
            console.print(Text(f"- {error}"))
