"""Produce the final BYOVD verdict for one assessment.

A deterministic verdict is always computed from the engine's evidence. If the
LLM is enabled and returns a verdict that passes validation, that verdict is
used (and the deterministic one is retained alongside for audit). Any LLM
failure, timeout, or validation rejection falls back to the deterministic
verdict with a recorded reason, so a scan never depends on the model being up.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from ..config import Config, get_config
from .bundle import build_bundle, evidence_ids, finding_categories
from .prompt import build_messages
from .providers import Provider, ProviderError, build_provider
from .validator import validate

VERDICT_VERSION = "9"

# Capabilities whose exposure to user mode is almost definitionally the bug:
# direct physical memory / hardware register / port / firmware access has no
# legitimate reason to be reachable by an unprivileged caller, so an
# unprotected path to one is a confident deterministic "vulnerable". Other
# capabilities (process, registry, file, module, cross-process memory) are
# routinely reached behind checks the catalog cannot see by API name
# (inline comparisons, IRP minor codes, IoGetRequestorProcess), so an
# unprotected path to one is only "inconclusive, review" here and left to the
# LLM or an analyst to decide.
HARDWARE_PRIMITIVES = frozenset({
    "physical_memory", "model_specific_registers", "io_port_access",
    "firmware_access", "pci_config",
})


@dataclass
class Verdict:
    verdict: str                       # vulnerable | not_vulnerable | inconclusive
    confidence: float
    source: str                        # llm | deterministic
    rationale: str
    cited_evidence_ids: list = field(default_factory=list)
    per_finding: list = field(default_factory=list)
    model: Optional[str] = None
    deterministic: Optional[dict] = None   # retained when the LLM decided
    fallback_reason: Optional[str] = None  # why the LLM verdict was not used
    version: str = VERDICT_VERSION

    def as_dict(self) -> dict:
        return {
            "verdict": self.verdict, "confidence": round(self.confidence, 3),
            "source": self.source, "rationale": self.rationale,
            "cited_evidence_ids": self.cited_evidence_ids, "per_finding": self.per_finding,
            "model": self.model, "deterministic": self.deterministic,
            "fallback_reason": self.fallback_reason, "version": self.version,
        }


def _has_tier(assessment: dict, tier: str) -> bool:
    return any(f.get("tier") == tier for f in assessment.get("findings", []))


def _tier_categories(assessment: dict, tier: str) -> set:
    return {f.get("category") for f in assessment.get("findings", []) if f.get("tier") == tier}


def deterministic_verdict(assessment: dict) -> Verdict:
    """Decide from engine evidence alone, conservatively.

    Static evidence can escalate to 'vulnerable' only with authoritative
    (known-vulnerable) evidence, or an unprotected code-path to a direct
    hardware/memory primitive. Other unprotected paths become 'inconclusive,
    review' because legitimate drivers reach those capabilities behind checks
    the catalog cannot recognise by API name.
    """
    band = assessment.get("risk_band", "info")
    if not assessment.get("is_driver"):
        return Verdict("not_vulnerable", 0.9, "deterministic",
                       "Not a kernel-mode driver, so it is not a BYOVD risk.")
    if _has_tier(assessment, "known_vulnerable"):
        return Verdict("vulnerable", 0.95, "deterministic",
                       "A reviewed detection rule identifies this as a known-vulnerable driver.")
    unprotected = _tier_categories(assessment, "unprotected")
    hardware = sorted(unprotected & HARDWARE_PRIMITIVES)
    if hardware:
        return Verdict("vulnerable", 0.8, "deterministic",
                       f"A direct hardware/memory primitive ({', '.join(hardware)}) is reachable "
                       "from the dispatch path with no access-control check found on that path, "
                       "which an unprivileged caller should never be able to reach.")
    if unprotected:
        return Verdict("inconclusive", 0.6, "deterministic",
                       f"A dangerous capability ({', '.join(sorted(unprotected))}) is reachable "
                       "from the dispatch path with no catalogued check on it, but legitimate "
                       "drivers reach this behind checks the analysis cannot see by name. Review.")
    if _has_tier(assessment, "reachable"):
        return Verdict("inconclusive", 0.5, "deterministic",
                       "A dangerous capability is reachable from the dispatch path; protection "
                       "on the path was detected, so manual confirmation is advised.")
    if not assessment.get("findings"):
        return Verdict("not_vulnerable", 0.6, "deterministic",
                       "No catalogued high-risk capability was observed in the imports.")
    if assessment.get("exposes_interface"):
        conf = 0.55 if band in ("critical", "high") else 0.45
        return Verdict("inconclusive", conf, "deterministic",
                       "A high-risk capability is present and the driver exposes a user-mode "
                       "interface, but static evidence cannot show whether the path is protected. "
                       "Run deep (code-path) analysis to decide.")
    return Verdict("inconclusive", 0.4, "deterministic",
                   "A capability was observed but no user-mode interface was found in the "
                   "binary, and no code-path evidence establishes reachability.")


def _has_reviewed_detection(assessment: dict) -> bool:
    return any(
        f.get("tier") == "known_vulnerable"
        and any(e.get("kind") == "yara" for e in f.get("evidence", []))
        for f in assessment.get("findings", [])
    )


def decide(assessment: dict, cfg: Optional[Config] = None,
           provider: Optional[Provider] = None) -> Verdict:
    """Return the final verdict for one assessment dict."""
    cfg = cfg or get_config()
    base = deterministic_verdict(assessment)

    if provider is None:
        provider = build_provider(cfg)
    if provider is None:
        base.fallback_reason = None if not cfg.llm.enabled else "LLM enabled but not configured"
        return base

    allowed = evidence_ids(assessment)
    system, user = build_messages(build_bundle(assessment))
    try:
        raw = provider.complete(system, user)
    except ProviderError as e:
        base.fallback_reason = f"LLM unavailable: {e}"
        base.deterministic = base.as_dict()
        return base

    result = validate(raw, allowed, finding_categories(assessment))
    reviewed = _has_reviewed_detection(assessment)
    has_unprotected_path = any(
        p.get("from_dispatch") and not p.get("checks")
        for f in assessment.get("findings", [])
        for p in f.get("reachable_paths", [])
    )
    if result.valid and result.verdict == "vulnerable" and not (reviewed or has_unprotected_path):
        result.valid = False
        result.errors.append(
            "vulnerable verdict has no reviewed detection or unprotected Ghidra dispatch path")
    # Ghidra's call graph is an over-approximation: it records API reachability
    # and recognized guard APIs, not data flow or whether an inline check
    # dominates the call. Let the model abstain or clear routine paths instead
    # of forcing every reachable API into a vulnerable verdict. A reviewed
    # identity match remains an absolute veto on a clean result.
    if result.valid and result.verdict == "not_vulnerable" and reviewed:
        result.valid = False
        result.errors.append(
            "not_vulnerable verdict contradicts a reviewed known-vulnerable detection")
    if not result.valid:
        base.fallback_reason = "LLM verdict rejected: " + "; ".join(result.errors)
        base.deterministic = base.as_dict()
        return base

    return Verdict(
        verdict=result.verdict,
        confidence=result.confidence if result.confidence is not None else 0.5,
        source="llm",
        rationale=result.rationale or "",
        cited_evidence_ids=result.cited_evidence_ids,
        per_finding=result.per_finding,
        model=f"{provider.name}:{provider.model}",
        deterministic=base.as_dict(),
    )
