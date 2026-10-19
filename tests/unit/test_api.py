"""API surface: scan submission (path + upload), polling, reports, errors."""
from __future__ import annotations

import time
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from guardian.api import create_app  # noqa: E402
from guardian.config import Config  # noqa: E402
from tests.conftest import make_pe  # noqa: E402


@pytest.fixture
def client(tmp_path):
    cfg = Config(work_dir=tmp_path / "work")
    app = create_app(cfg, serve_frontend=False)
    with TestClient(app) as c:
        yield c


def _wait(client: TestClient, job_id: str, timeout: float = 20.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        job = client.get(f"/api/jobs/{job_id}").json()
        if job["status"] in ("completed", "failed"):
            return job
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} did not finish within {timeout}s")


def test_health_and_config(client):
    assert client.get("/api/health").json()["status"] == "ok"
    cfg = client.get("/api/config").json()
    assert "ghidra_available" in cfg and "llm_provider" in cfg


def test_scan_path_completes_and_reports(client, tmp_path):
    driver = tmp_path / "driver.sys"
    driver.write_bytes(make_pe(subsystem=1))
    resp = client.post("/api/scan", json={"path": str(driver), "mode": "fast"})
    assert resp.status_code == 200
    job_id = resp.json()["job_id"]

    job = _wait(client, job_id)
    assert job["status"] == "completed"

    report = client.get(f"/api/jobs/{job_id}/report").json()
    assert report["summary"]["artifacts"] >= 1
    assert report["driver_assessments"][0]["verdict"]["source"] == "deterministic"

    md = client.get(f"/api/jobs/{job_id}/report.md")
    assert md.status_code == 200 and md.text.startswith("# Driver Guardian scan report")

    listed = next(j for j in client.get("/api/jobs").json() if j["id"] == job_id)
    assert listed["outcome"]["drivers"] == 1
    assert sum(listed["outcome"]["verdicts"].values()) == 1

    events = client.get(f"/api/jobs/{job_id}/events").json()
    assert events["events"] and events["last_id"] >= events["events"][-1]["id"] - 1


def test_scan_upload(client, tmp_path):
    data = make_pe(subsystem=1)
    resp = client.post("/api/scan/upload", files={"file": ("up.sys", data, "application/octet-stream")})
    assert resp.status_code == 200
    job = _wait(client, resp.json()["job_id"])
    assert job["status"] == "completed"


def test_scan_missing_path_is_400(client):
    assert client.post("/api/scan", json={"path": "/no/such/file.sys"}).status_code == 400


def test_unknown_job_is_404(client):
    assert client.get("/api/jobs/deadbeef").status_code == 404
    assert client.get("/api/jobs/deadbeef/report").status_code == 404


def test_bad_mode_rejected(client, tmp_path):
    driver = tmp_path / "d.sys"
    driver.write_bytes(make_pe(subsystem=1))
    assert client.post("/api/scan", json={"path": str(driver), "mode": "nope"}).status_code == 422
