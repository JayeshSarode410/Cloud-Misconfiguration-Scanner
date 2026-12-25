"""Saves a scan as a JSON file."""

import json
from pathlib import Path

from scanner.engine import ScanResult


def write_json(result: ScanResult, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result.to_dict(), indent=2) + "\n", encoding="utf-8")
