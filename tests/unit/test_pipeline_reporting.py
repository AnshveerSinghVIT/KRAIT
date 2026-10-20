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


def test_accepted_yara_rule_escalates_to_known_vulnerable(tmp_path, pe_bytes):
    pytest.importorskip("yara")
    from guardian.config import Config
    from guardian.storage import Store

    rules = tmp_path / "rules"
    (rules / "accepted").mkdir(parents=True)
    (rules / "accepted" / "kv.yar").write_text(
        'rule Test_KnownVulnDriver { strings: $a = "GUARDIAN_KV_MARKER" condition: $a }')
    cfg = Config(work_dir=tmp_path / "work", yara_rules_dir=rules)
    store = Store(cfg.db_path)
    try:
        source = tmp_path / "vuln.sys"
        source.write_bytes(pe_bytes(subsystem=1, payload=b"GUARDIAN_KV_MARKER"))
        report = build_report(store, run_scan(source, store=store, cfg=cfg))
    finally:
        store.close()

    assessment = report["driver_assessments"][0]["assessment"]
    assert assessment["risk_band"] == "critical"
    top = assessment["findings"][0]
    assert top["category"] == "known_vulnerable_driver" and top["tier"] == "known_vulnerable"
    assert any(e["kind"] == "yara" and "Test_KnownVulnDriver" in e["detail"] for e in top["evidence"])
    assert "yara" in report["static_cache_key"]


def test_deep_mode_runs_ghidra_stage_and_caches_evidence(store, cfg, tmp_path, pe_bytes, monkeypatch):
    import guardian.ghidra as ghidra_pkg
    from guardian.config import GhidraConfig
    from guardian.ghidra.runner import GhidraResult

    # Pretend Ghidra is installed, and stub the analysis itself.
    headless = tmp_path / "support" / "analyzeHeadless.bat"
    headless.parent.mkdir(parents=True, exist_ok=True)
    headless.write_text("echo")
    cfg.ghidra = GhidraConfig(home=tmp_path, headless=headless)

    calls = {"n": 0}

    def fake_analyze(binary, config=None, catalog=None, runner=None):
        calls["n"] += 1
        return GhidraResult(ok=True, available=True,
                            dispatch_routines=["DispatchDeviceControl"],
                            paths=[{"category": "physical_memory", "api": "MmMapIoSpace",
                                    "function": "DispatchDeviceControl", "call_site": "0x1",
                                    "from_dispatch": True, "checks": [], "depth": 0}])

    monkeypatch.setattr(ghidra_pkg, "analyze", fake_analyze)

    source = tmp_path / "driver.sys"
    source.write_bytes(pe_bytes(subsystem=1))
    job = run_scan(source, mode="deep", store=store, cfg=cfg)

    stats = store.get_job(job)["stats"]["analysis"]
    assert stats["deep"] is True and "ghidra" in stats["cache_key"]
    assert calls["n"] == 1
    # raw Ghidra evidence is cached under its own stage for reuse
    sha = store.artifacts_for_job(job)[0]["sha256"]
    assert store.latest_analysis(sha, "ghidra")["result"]["paths"]

    report = build_report(store, job)
    assert report["driver_assessments"][0]["analysis_status"] == "ok"


def test_report_rejects_unknown_job_and_scan_rejects_missing_input(store, cfg, tmp_path):
    with pytest.raises(KeyError, match="no such job"):
        build_report(store, "does-not-exist")
    with pytest.raises(FileNotFoundError, match="does not exist"):
        run_scan(tmp_path / "missing.sys", store=store, cfg=cfg)
    assert store.list_jobs() == []


def test_report_metrics_summarise_the_same_drivers_the_report_lists(store, cfg, tmp_path, pe_bytes):
    """The metrics block must be derived from the report's own drivers.

    The UI shows these numbers beside the driver table, so a count that does
    not match the table would be a lie told confidently.
    """
    source = tmp_path / "pkg"
    source.mkdir()
    (source / "driver.sys").write_bytes(pe_bytes(subsystem=1))

    report = build_report(store, run_scan(source, store=store, cfg=cfg))
    metrics = report["summary"]["metrics"]
    drivers = report["driver_assessments"]

    assert metrics["drivers"] == len(drivers)
    assert metrics["decided"] + report["summary"]["verdicts"].get("inconclusive", 0) == len(drivers)
    assert sum(metrics["findings_by_tier"].values()) == report["summary"]["finding_count"]
    assert sum(metrics["findings_by_category"].values()) == report["summary"]["finding_count"]
    # Decisiveness is a share of the drivers, so it stays inside [0, 1].
    assert metrics["decisiveness"] is None or 0.0 <= metrics["decisiveness"] <= 1.0


def test_report_metrics_on_an_empty_scan_do_not_divide_by_zero(store, cfg, tmp_path):
    source = tmp_path / "empty"
    source.mkdir()
    (source / "notes.txt").write_text("no drivers here", encoding="utf-8")

    metrics = build_report(store, run_scan(source, store=store, cfg=cfg))["summary"]["metrics"]
    assert metrics["drivers"] == 0
    assert metrics["decisiveness"] is None
    assert metrics["risk_score"] == {"max": None, "mean": None}
