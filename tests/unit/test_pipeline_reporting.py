"""End-to-end coverage for static scan persistence and report generation."""
from __future__ import annotations

import json

import pytest

from guardian.pipeline import run_and_report, run_scan
from guardian.reporting import build_report, render_markdown, write_reports


def test_scan_caches_analysis_and_report_preserves_duplicate_origins(store, cfg, tmp_path, pe_bytes):
    source = tmp_path / "package"
    (source / "one").mkdir(parents=True)
    (source / "two").mkdir()
    driver = pe_bytes(subsystem=1)
    (source / "one" / "driver.sys").write_bytes(driver)
    (source / "two" / "copy.bin").write_bytes(driver)

    first_job = run_scan(source, store=store, cfg=cfg)
    first_report = build_report(store, first_job)
    assert first_report["job"]["status"] == "completed"
    assert first_report["summary"]["static_analysis"] == {
        "unique_targets": 1,
        "by_status": {"ok": 1},
    }
    assert len(first_report["driver_assessments"]) == 1
    candidate = first_report["driver_assessments"][0]
    assert candidate["analysis_status"] == "ok"
    assert len(candidate["origins"]) == 2
    assert "driver.sys" in render_markdown(first_report)

    second_job = run_scan(source, store=store, cfg=cfg)
    second_stats = store.get_job(second_job)["stats"]["analysis"]
    assert second_stats["analyzed"] == 1 and second_stats["cache_hits"] == 1

    paths = write_reports(first_report, tmp_path / "reports")
    persisted = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert persisted["job"]["id"] == first_job
    assert paths["markdown"].read_text(encoding="utf-8").startswith("# Driver Guardian scan report")


def test_run_and_report_writes_both_formats(store, cfg, tmp_path, pe_bytes):
    source = tmp_path / "driver.sys"
    source.write_bytes(pe_bytes(subsystem=1))
    messages: list[str] = []

    job_id, report, paths = run_and_report(
        source,
        tmp_path / "output",
        store=store,
        cfg=cfg,
        progress=messages.append,
    )

    assert report["job"]["id"] == job_id
    assert paths["json"].is_file() and paths["markdown"].is_file()
    assert messages[-2:] == ["building report", f"wrote reports to {tmp_path / 'output'}"]


def test_report_rejects_unknown_job_and_scan_rejects_missing_input(store, cfg, tmp_path):
    with pytest.raises(KeyError, match="no such job"):
        build_report(store, "does-not-exist")
    with pytest.raises(FileNotFoundError, match="does not exist"):
        run_scan(tmp_path / "missing.sys", store=store, cfg=cfg)
    assert store.list_jobs() == []
