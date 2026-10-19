"""CLI smoke tests using only synthetic, non-executable PE fixtures."""
from __future__ import annotations

import json

from guardian.cli import main


def test_cli_scan_report_and_jobs(tmp_path, pe_bytes, capsys):
    source = tmp_path / "sample.sys"
    source.write_bytes(pe_bytes(subsystem=1))
    work_dir = tmp_path / "work"
    output_dir = tmp_path / "reports"

    status = main([
        "--work-dir", str(work_dir), "scan", str(source), "--output", str(output_dir),
    ])
    captured = capsys.readouterr()
    assert status == 0
    assert "Scan complete:" in captured.out
    assert "building report" in captured.err
    json_report = next(output_dir.glob("guardian-*.json"))
    report = json.loads(json_report.read_text(encoding="utf-8"))
    job_id = report["job"]["id"]

    status = main(["--work-dir", str(work_dir), "report", job_id, "--output", str(output_dir)])
    assert status == 0
    capsys.readouterr()
    status = main(["--work-dir", str(work_dir), "jobs"])
    listed = json.loads(capsys.readouterr().out)
    assert status == 0 and listed[0]["id"] == job_id


def test_cli_reports_input_error_without_creating_a_job(tmp_path, capsys):
    status = main(["--work-dir", str(tmp_path / "work"), "scan", str(tmp_path / "missing")])
    captured = capsys.readouterr()
    assert status == 1
    assert "scan input does not exist" in captured.err
