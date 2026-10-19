"""JSON and Markdown reports built from the SQLite manifest.

Reports deliberately read the scan record back from :class:`Store` instead of
using in-memory pipeline objects. That retains provenance, skipped items, and
analysis failures after the scanning process exits.
"""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..pipeline import ANALYZE_RELEVANCE, static_cache_key
from ..storage import Store

REPORT_VERSION = "1"
BAND_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

COMMON_LIMITATIONS = [
    "Dynamically resolved APIs (looked up at runtime) are not visible in the import table.",
    "No analyzed binary was loaded or executed.",
]
STATIC_LIMITATIONS = [
    "Static analysis only: findings are derived from imports, strings, headers and YARA rules.",
    "Static tiers stop at 'exposed'. A finding is marked 'reachable' or 'unprotected' only "
    "with code-level path evidence; run a deep scan (Ghidra) to obtain it.",
]
DEEP_LIMITATIONS = [
    "Deep scan: Ghidra call-graph analysis over-approximates dispatch entry points and "
    "records checks by API call, not by data flow, so a check that guards a different "
    "branch can still be counted as present on the path.",
    "Drivers Ghidra could not analyse fall back to their static tiers.",
]
# Kept for callers that imported the old constant.
LIMITATIONS = STATIC_LIMITATIONS + COMMON_LIMITATIONS


def limitations_for(job: dict) -> list:
    deep = bool(((job.get("stats") or {}).get("analysis") or {}).get("deep"))
    return (DEEP_LIMITATIONS if deep else STATIC_LIMITATIONS) + COMMON_LIMITATIONS


def _timestamp(value: float | None) -> str | None:
    if value is None:
        return None
    timestamp = datetime.fromtimestamp(value, tz=timezone.utc).isoformat(timespec="seconds")
    return timestamp.replace("+00:00", "Z")


def _provenance(store: Store, artifact_id: str) -> list[dict]:
    """Return the root-to-artifact path without exposing database internals."""
    return [
        {
            "id": item["id"],
            "name": item["name"],
            "member_path": item["member_path"],
            "method": item["method"],
            "kind": item["kind"],
            "depth": item["depth"],
        }
        for item in store.parent_chain(artifact_id)
    ]


def _analysis_row(store: Store, sha256: str, cache_key: str) -> dict:
    """Fetch the current static result, never silently substituting stale data."""
    row = store.get_analysis(sha256, "static", cache_key)
    if row is None:
        return {
            "status": "not_run",
            "cache_key": cache_key,
            "result": None,
            "error": None,
            "duration_s": None,
        }
    return {
        "status": row["status"],
        "cache_key": row["cache_key"],
        "result": row.get("result"),
        "error": row.get("error"),
        "duration_s": round(row["duration"], 3) if row.get("duration") is not None else None,
        "created_at": _timestamp(row.get("created")),
    }


def _artifact_record(store: Store, artifact: dict, analysis: dict | None) -> dict:
    """Serialize one discovery record and its audit trail into the report."""
    fields = (
        "id", "sha256", "name", "member_path", "stored_path", "kind", "description",
        "method", "depth", "size", "source_offset", "extension_mismatch", "relevance",
        "reason", "duplicate_of", "status", "error",
    )
    record = {name: artifact.get(name) for name in fields}
    record["provenance"] = _provenance(store, artifact["id"])
    record["analysis"] = analysis
    return record


def _candidate_record(artifact: dict, analysis: dict, origins: list[list[dict]]) -> dict:
    """Make the risk-ranked driver view small while retaining all origins."""
    result = analysis.get("result") or {}
    assessment = result.get("assessment") if isinstance(result, dict) else None
    verdict = result.get("verdict") if isinstance(result, dict) else None
    return {
        "artifact_id": artifact["id"],
        "sha256": artifact["sha256"],
        "name": artifact["name"],
        "relevance": artifact["relevance"],
        "analysis_status": analysis["status"],
        "verdict": verdict,
        "assessment": assessment,
        "origins": origins,
    }


def job_outcome(store: Store, job: dict) -> dict:
    """Small per-job summary for list views: driver count and verdict counts.

    Reads the analysis cache under the key the scan recorded, so it is cheap
    (one indexed lookup per unique driver) and never re-runs analysis.
    """
    cache_key = ((job.get("stats") or {}).get("analysis") or {}).get("cache_key")
    drivers = [a for a in store.artifacts_for_job(job["id"])
               if a.get("relevance") in ("driver", "efi_driver") and a.get("sha256")
               and not a.get("duplicate_of")]
    verdicts: Counter = Counter()
    if cache_key:
        for a in drivers:
            row = store.get_analysis(a["sha256"], "static", cache_key)
            verdict = ((row or {}).get("result") or {}).get("verdict") or {}
            verdicts[verdict.get("verdict", "not_analyzed")] += 1
    return {"drivers": len(drivers), "verdicts": dict(verdicts)}


def build_report(store: Store, job_id: str) -> dict:
    """Build a complete report for ``job_id`` from persisted manifest data.

    Every artifact is included, including duplicates, skipped items, and
    extraction failures. Static results use the current cache key so an old
    analysis cannot accidentally be represented as current.
    """
    job = store.get_job(job_id)
    if job is None:
        raise KeyError(f"no such job: {job_id}")

    # Prefer the key the scan actually used: recomputing it here could differ
    # if the scan ran with another rules directory or config.
    cache_key = ((job.get("stats") or {}).get("analysis") or {}).get("cache_key") \
        or static_cache_key()
    artifacts = store.artifacts_for_job(job_id)
    analyses: dict[str, dict] = {}
    for artifact in artifacts:
        sha256 = artifact.get("sha256")
        if sha256 and artifact.get("relevance") in ANALYZE_RELEVANCE:
            analyses.setdefault(sha256, _analysis_row(store, sha256, cache_key))

    records = [
        _artifact_record(store, artifact, analyses.get(artifact.get("sha256")))
        for artifact in artifacts
    ]
    by_sha: dict[str, list[dict]] = {}
    for artifact in artifacts:
        if artifact.get("sha256"):
            by_sha.setdefault(artifact["sha256"], []).append(artifact)

    candidates: list[dict] = []
    for artifact in artifacts:
        if artifact.get("relevance") not in ("driver", "efi_driver") or artifact.get("duplicate_of"):
            continue
        analysis = analyses.get(artifact["sha256"])
        if analysis is None:
            continue
        origins = [_provenance(store, origin["id"]) for origin in by_sha[artifact["sha256"]]]
        candidates.append(_candidate_record(artifact, analysis, origins))

    def risk_key(candidate: dict) -> tuple[int, int, str]:
        assessment = candidate.get("assessment") or {}
        return (
            BAND_ORDER.get(assessment.get("risk_band"), len(BAND_ORDER)),
            -int(assessment.get("risk_score", 0)),
            candidate["name"].lower(),
        )

    candidates.sort(key=risk_key)
    analysis_states = Counter(row["status"] for row in analyses.values())
    risk_bands = Counter(
        (candidate.get("assessment") or {}).get("risk_band", "unassessed")
        for candidate in candidates
    )
    finding_count = sum(
        len((candidate.get("assessment") or {}).get("findings", []))
        for candidate in candidates
    )
    verdicts = Counter(
        (candidate.get("verdict") or {}).get("verdict", "none") for candidate in candidates
    )
    verdict_sources = Counter(
        (candidate.get("verdict") or {}).get("source") for candidate in candidates
        if candidate.get("verdict")
    )

    return {
        "report_version": REPORT_VERSION,
        "generated_at": _timestamp(datetime.now(tz=timezone.utc).timestamp()),
        "static_cache_key": cache_key,
        "job": {
            "id": job["id"],
            "input_path": job["input_path"],
            "input_name": job["input_name"],
            "mode": job["mode"],
            "status": job["status"],
            "stage": job["stage"],
            "created_at": _timestamp(job["created"]),
            "updated_at": _timestamp(job["updated"]),
            "options": job["options"],
            "stats": job["stats"],
            "error": job["error"],
        },
        "summary": {
            "artifacts": len(records),
            "unique_content": len(by_sha),
            "by_kind": dict(sorted(Counter(item["kind"] for item in artifacts).items())),
            "by_relevance": dict(sorted(Counter(item["relevance"] for item in artifacts).items())),
            "by_status": dict(sorted(Counter(item["status"] for item in artifacts).items())),
            "static_analysis": {
                "unique_targets": len(analyses),
                "by_status": dict(sorted(analysis_states.items())),
            },
            "driver_risk": dict(sorted(risk_bands.items(), key=lambda item: BAND_ORDER.get(item[0], 99))),
            "finding_count": finding_count,
            "verdicts": dict(sorted(verdicts.items())),
            "verdict_sources": dict(sorted(verdict_sources.items())),
        },
        "driver_assessments": candidates,
        "artifacts": records,
        "limitations": limitations_for(job),
    }


def _md(value: Any) -> str:
    """Render arbitrary manifest text safely in a compact Markdown cell."""
    if value is None:
        return "—"
    return str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _provenance_text(origins: list[list[dict]]) -> list[str]:
    paths: list[str] = []
    for origin in origins:
        path = " → ".join(_md(item["name"]) for item in origin)
        if path and path not in paths:
            paths.append(path)
    return paths


def render_markdown(report: dict) -> str:
    """Render a human-readable Markdown view of :func:`build_report`."""
    job = report["job"]
    summary = report["summary"]
    states = ", ".join(f"{key}: {value}" for key, value in summary["static_analysis"]["by_status"].items())
    bands = ", ".join(f"{key}: {value}" for key, value in summary["driver_risk"].items())
    lines = [
        "# Driver Guardian scan report",
        "",
        f"- **Job:** `{_md(job['id'])}`",
        f"- **Input:** `{_md(job['input_path'])}`",
        f"- **Status:** {_md(job['status'])} ({_md(job['stage'])})",
        f"- **Generated:** {_md(report['generated_at'])}",
        "",
        "## Summary",
        "",
        f"- Artifacts: {summary['artifacts']} ({summary['unique_content']} unique content blobs)",
        f"- Static-analysis targets: {summary['static_analysis']['unique_targets']}",
        f"- Static-analysis status: {_md(states or 'none')}",
        f"- Driver findings: {summary['finding_count']}",
        f"- Driver risk bands: {_md(bands or 'none')}",
        "",
        "## Driver assessments",
        "",
    ]
    candidates = report["driver_assessments"]
    if not candidates:
        lines.append("No kernel-driver candidates were analyzed.")
    for candidate in candidates:
        assessment = candidate.get("assessment")
        if not assessment:
            lines.extend([
                f"### {_md(candidate['name'])}",
                "",
                f"Static analysis status: **{_md(candidate['analysis_status'])}**.",
                "",
            ])
            continue
        lines.extend([
            f"### [{_md(assessment['risk_band']).upper()}] {_md(candidate['name'])} — {assessment['risk_score']}/100",
            "",
            f"- SHA-256: `{_md(candidate['sha256'])}`",
            f"- Summary: {_md(assessment.get('summary'))}",
        ])
        verdict = candidate.get("verdict")
        if verdict:
            src = verdict.get("source")
            label = "LLM" if src == "llm" else "deterministic"
            if verdict.get("model"):
                label += f" ({_md(verdict['model'])})"
            lines.append(
                f"- **Verdict: {_md(verdict.get('verdict')).upper()}** "
                f"(confidence {verdict.get('confidence')}, {label}) — {_md(verdict.get('rationale'))}")
            if verdict.get("cited_evidence_ids"):
                lines.append(f"- Cited evidence: {_md(', '.join(verdict['cited_evidence_ids']))}")
            if verdict.get("fallback_reason"):
                lines.append(f"- Fallback: {_md(verdict['fallback_reason'])}")
        for path in _provenance_text(candidate["origins"]):
            lines.append(f"- Provenance: {_md(path)}")
        findings = assessment.get("findings", [])
        if findings:
            lines.extend(["", "| Capability | Tier | Severity | Score |", "| --- | --- | --- | ---: |"])
            for finding in findings:
                lines.append(
                    f"| {_md(finding.get('title'))} | {_md(finding.get('tier'))} | "
                    f"{_md(finding.get('severity'))} | {_md(finding.get('score'))} |"
                )
        notes = assessment.get("notes", [])
        if notes:
            lines.extend(["", f"- Notes: {_md('; '.join(notes))}"])
        lines.append("")

    lines.extend(["## Artifact inventory", "", "| Name | Kind | Relevance | Status | Size | Reason |", "| --- | --- | --- | --- | ---: | --- |"])
    for artifact in report["artifacts"]:
        lines.append(
            f"| {_md(artifact['name'])} | {_md(artifact['kind'])} | {_md(artifact['relevance'])} | "
            f"{_md(artifact['status'])} | {artifact['size']} | {_md(artifact['reason'])} |"
        )
    lines.extend(["", "## Limitations", ""])
    lines.extend(f"- {_md(limitation)}" for limitation in report["limitations"])
    return "\n".join(lines) + "\n"


def write_reports(report: dict, output_dir: str | Path) -> dict[str, Path]:
    """Write JSON and Markdown reports and return their final paths."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    job_id = report["job"]["id"]
    json_path = out / f"guardian-{job_id}.json"
    markdown_path = out / f"guardian-{job_id}.md"
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    markdown_path.write_text(render_markdown(report), encoding="utf-8")
    return {"json": json_path, "markdown": markdown_path}
