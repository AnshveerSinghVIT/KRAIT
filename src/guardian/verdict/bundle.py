"""Build the evidence bundle the verdict LLM is allowed to see.

The LLM never receives raw file bytes or extracted strings as instructions.
It receives only this structured, engine-produced summary: the driver facts,
the access-control signals, and every finding with its citable evidence IDs.
Keeping the bundle small and ID-addressable is what lets the validator reject
any claim the model did not ground in real evidence.
"""
from __future__ import annotations

from typing import Any


def build_bundle(assessment: dict) -> dict:
    """Project an assessment dict into the compact bundle sent to the model."""
    findings = []
    for f in assessment.get("findings", []):
        findings.append({
            "category": f.get("category"),
            "title": f.get("title"),
            "tier": f.get("tier"),
            "severity": f.get("severity"),
            "score": f.get("score"),
            "rationale": f.get("rationale"),
            # Keep checks attached to their own paths. A check on one handler
            # must not make a separate unchecked path look protected.
            "reachable_paths": [
                {
                    "api": p.get("api"),
                    "function": p.get("function"),
                    "call_site": p.get("call_site"),
                    "from_dispatch": bool(p.get("from_dispatch")),
                    "checks": [c for c in (p.get("checks") or []) if isinstance(c, str)],
                    "depth": p.get("depth"),
                }
                for p in (f.get("reachable_paths") or [])
            ],
            "evidence": [
                {"id": e.get("id"), "kind": e.get("kind"), "detail": e.get("detail"),
                 "location": e.get("location")}
                for e in f.get("evidence", [])
            ],
        })
    return {
        "driver_name": assessment.get("driver_name"),
        "sha256": assessment.get("sha256"),
        "is_driver": assessment.get("is_driver"),
        "exposes_interface": assessment.get("exposes_interface"),
        "device_names": assessment.get("device_names", []),
        "protections": assessment.get("protections", []),
        "deterministic_risk_score": assessment.get("risk_score"),
        "deterministic_risk_band": assessment.get("risk_band"),
        "findings": findings,
    }


def evidence_ids(assessment: dict) -> set:
    """Every evidence ID present in the assessment; the citation whitelist."""
    ids: set[str] = set()
    for f in assessment.get("findings", []):
        for e in f.get("evidence", []):
            if e.get("id"):
                ids.add(e["id"])
    return ids


def finding_categories(assessment: dict) -> set:
    return {f.get("category") for f in assessment.get("findings", []) if f.get("category")}
