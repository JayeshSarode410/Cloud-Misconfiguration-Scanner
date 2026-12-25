import threading

import pytest
from fastapi.testclient import TestClient

from api import main
from scanner.aws_client import ConnectionFailed
from scanner.engine import ScanResult
from scanner.models import Finding, Severity


def fake_scan(mode):
    finding = Finding("id", Severity.HIGH, "S3", "bucket", "title", "description", "fix")
    return ScanResult(mode, "123456789012", "2026-01-01T00:00:00+00:00", [finding], ["a problem"])


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "scan", fake_scan)
    return TestClient(main.create_app(tmp_path / "scans.db"), base_url="http://localhost")


def test_scan_is_saved_and_can_be_read_back(client):
    response = client.post("/api/scans", json={"mode": "demo"})
    assert response.status_code == 201
    scan = response.json()
    assert scan["counts"] == {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0}
    assert scan["findings"][0]["severity"] == "HIGH"
    assert scan["errors"] == ["a problem"]
    assert client.get(f"/api/scans/{scan['id']}").json() == scan


def test_history_is_newest_first_without_findings(client):
    for mode in ("demo", "aws"):
        client.post("/api/scans", json={"mode": mode})
    history = client.get("/api/scans").json()
    assert [scan["mode"] for scan in history] == ["aws", "demo"]
    assert "findings" not in history[0]


def test_real_demo_scan_through_the_api(client, monkeypatch):
    from scanner.aws_client import scan
    monkeypatch.setattr(main, "scan", scan)
    assert len(client.post("/api/scans", json={"mode": "demo"}).json()["findings"]) == 23


def test_connection_failure_is_explained_and_not_saved(client, monkeypatch):
    def fail(mode):
        raise ConnectionFailed("Could not connect to AWS: no credentials")

    monkeypatch.setattr(main, "scan", fail)
    response = client.post("/api/scans", json={"mode": "aws"})
    assert response.status_code == 502
    assert "no credentials" in response.json()["detail"]
    assert client.get("/api/scans").json() == []

    monkeypatch.setattr(main, "scan", fake_scan)  # a failure must not block later scans
    assert client.post("/api/scans", json={"mode": "demo"}).status_code == 201


def test_scans_cannot_overlap(client, monkeypatch):
    started, finish = threading.Event(), threading.Event()

    def slow_scan(mode):
        started.set()
        finish.wait(5)
        return fake_scan(mode)

    monkeypatch.setattr(main, "scan", slow_scan)
    first = threading.Thread(target=client.post, args=("/api/scans",), kwargs={"json": {"mode": "demo"}})
    first.start()
    assert started.wait(5)
    try:
        assert client.post("/api/scans", json={"mode": "aws"}).status_code == 409
    finally:
        finish.set()
        first.join()


def test_bad_requests_are_rejected(client):
    assert client.post("/api/scans", json={"mode": "other"}).status_code == 422
    assert client.get("/api/scans/999").status_code == 404


def test_other_websites_cannot_use_the_api(client):
    assert client.get("/api/scans", headers={"Host": "evil.example"}).status_code == 400
    # Browsers let any site send text/plain across origins, but not JSON.
    response = client.post(
        "/api/scans", content='{"mode": "aws"}', headers={"Content-Type": "text/plain"},
    )
    assert response.status_code == 422


def test_dashboard_is_served(client):
    assert "Cloud Misconfiguration Scanner" in client.get("/").text
