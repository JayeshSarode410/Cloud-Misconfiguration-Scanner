"""Tests the whole scan in demo mode, plus the command line and reports."""

import json
import os

import pytest

from scanner import cli, engine
from scanner.aws_client import scan
from scanner.models import CheckResult, Finding, Severity


@pytest.fixture(scope="module")
def demo_result():
    return scan("demo")


def test_demo_finds_the_seeded_mistakes(demo_result):
    assert demo_result.errors == []
    assert demo_result.counts() == {"CRITICAL": 3, "HIGH": 14, "MEDIUM": 4, "LOW": 2}
    text = " ".join(f.resource + f.description for f in demo_result.findings)
    for safe in (
        "demo-backups", "demo-log-reader", "demo-website (", "demo-office-ssh",
        "demo-new-web-app", "demo-private-backup",
    ):
        assert safe not in text


def test_findings_are_sorted_worst_first(demo_result):
    severities = [f.severity for f in demo_result.findings]
    assert severities == sorted(severities, reverse=True)


def test_demo_ignores_and_restores_user_aws_settings(monkeypatch):
    monkeypatch.setenv("AWS_PROFILE", "profile-that-does-not-exist")
    monkeypatch.setattr(engine, "CHECKS", [])
    assert scan("demo").account_id == "123456789012"
    assert os.environ["AWS_PROFILE"] == "profile-that-does-not-exist"


def test_crashed_check_is_reported_and_others_still_run(monkeypatch):
    finding = Finding("id", Severity.LOW, "S3", "bucket", "title", "description", "fix")

    def broken(session):
        raise KeyError("oops")

    monkeypatch.setattr(engine, "CHECKS", [broken, lambda session: CheckResult([finding])])
    result = engine.run_scan(None, "1", "demo")
    assert result.findings == [finding]
    assert "broken" in result.errors[0]


def test_cli_demo_prints_and_saves_json(monkeypatch, tmp_path, capsys, demo_result):
    monkeypatch.setattr(cli, "scan", lambda mode, profile: demo_result)
    path = tmp_path / "out" / "report.json"
    assert cli.main(["--demo", "--json", str(path)]) == 0
    assert "23 findings: 3 critical" in capsys.readouterr().out
    assert json.loads(path.read_text(encoding="utf-8")) == demo_result.to_dict()


def test_cli_reports_connection_failure(capsys):
    assert cli.main(["--profile", "profile-that-does-not-exist"]) == 2
    assert "Could not connect to AWS" in capsys.readouterr().out
