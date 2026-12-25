"""Command line: python -m scanner.cli --demo

Exit codes: 0 = scan completed, 1 = some settings could not be read,
2 = could not connect or save the report.
"""

import argparse
import sys
from pathlib import Path

from rich.console import Console

from scanner.aws_client import ConnectionFailed, scan
from scanner.reports.json_report import write_json
from scanner.reports.terminal import print_report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m scanner.cli",
        description="Find common security misconfigurations in S3, IAM and EC2.",
    )
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--demo", action="store_true", help="scan a simulated account")
    target.add_argument("--profile", help="AWS CLI profile to use for a real scan")
    parser.add_argument("--json", type=Path, metavar="FILE", help="also save the results as JSON")
    args = parser.parse_args(argv)

    console = Console()
    try:
        with console.status("Scanning..."):
            result = scan("demo" if args.demo else "aws", args.profile)
    except ConnectionFailed as error:
        console.print(f"{error}", style="red", markup=False)
        console.print("To try the scanner without an AWS account, add --demo.")
        return 2

    print_report(result, console)
    if args.json:
        try:
            write_json(result, args.json)
        except OSError as error:
            console.print(f"Could not save the JSON report: {error}", style="red", markup=False)
            return 2
        console.print(f"Saved to {args.json}", markup=False)
    return 1 if result.errors else 0


if __name__ == "__main__":
    sys.exit(main())
