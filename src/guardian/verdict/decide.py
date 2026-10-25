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

VERDICT_VERSION = "11"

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


# Capabilities that give a caller the machine, not just a file or a process
# handle. "Kernel" primitives are software-level abuse routes (kill a protected
# process, read another process, strip callbacks, load a driver).
KERNEL_PRIMITIVES = frozenset({
    "arbitrary_memory_rw", "process_control", "callback_tampering", "module_loading",
    "driver_object_access", "token_manipulation",
})
HARDWARE_PRIMITIVES = HARDWARE_PRIMITIVES | {"control_register_access"}
# Routine in many drivers on their own; telling in a small single-purpose driver.
SUPPORTING = frozenset({"process_access", "file_access", "registry_access"})

# Only an authorisation check makes a path safe. Probing a buffer or checking
# the previous mode validates input; it does not stop an unprivileged caller.
AUTHZ_CHECKS = frozenset({"privilege_check"})
# A small, non-PnP driver is the BYOVD shape: one purpose, one device, loaded on
# demand. Full subsystems and hardware function drivers are not.
SMALL_FUNCTIONS = 450
MAX_LEGACY_SLOTS = 6


def _unguarded(assessment: dict) -> dict:
    """category -> list of user-reachable paths with no authorisation check."""
    out: dict = {}
    for f in assessment.get("findings", []):
        for p in f.get("reachable_paths", []):
            if not p.get("from_dispatch"):
                continue
            if AUTHZ_CHECKS & set(p.get("checks") or []):
                continue
            out.setdefault(f.get("category"), []).append(p)
    return out


def deterministic_verdict(assessment: dict) -> Verdict:
    """Decide from engine evidence alone.

    BYOVD risk is a profile, not a single API: a primitive that hands over the
    machine, reachable from the device-control handler of a small single-purpose
    driver, with no authorisation check on the path. Hardware function drivers
    (PnP-bound) reach ports and MMIO legitimately and large subsystem drivers
    reach process APIs behind checks the analysis cannot name, so those stay
    out of the vulnerable bucket.
    """
    if not assessment.get("is_driver"):
        return Verdict("not_vulnerable", 0.9, "deterministic",
                       "Not a kernel-mode driver, so it is not a BYOVD risk.")
    if _has_tier(assessment, "known_vulnerable"):
        return Verdict("vulnerable", 0.95, "deterministic",
                       "A reviewed detection rule identifies this as a known-vulnerable driver.")
    traits = assessment.get("traits") or {}
    unguarded = _unguarded(assessment)
    hw = sorted(set(unguarded) & HARDWARE_PRIMITIVES)
    kern = sorted(set(unguarded) & KERNEL_PRIMITIVES)
    sup = sorted(set(unguarded) & SUPPORTING)
    pnp = bool(traits.get("pnp_bound"))
    small = 0 < int(traits.get("functions") or 0) <= SMALL_FUNCTIONS
    legacy = (not pnp) and int(traits.get("slot_count") or 0) <= MAX_LEGACY_SLOTS
    resolved = traits.get("dispatch_kind") in ("irp", "wdf_or_indirect")

    prim = hw + kern
    if prim and not pnp and small:
        return Verdict("vulnerable", 0.85, "deterministic",
                       f"A dangerous primitive ({', '.join(prim)}) is reachable from the driver's "
                       "device-control handler with no authorisation check on the path, in a small "
                       "single-purpose driver that is not bound to hardware through PnP. That is "
                       "the shape of a bring-your-own-vulnerable-driver.")
    if hw and not pnp and int(traits.get("functions") or 0) <= 800:
        return Verdict("vulnerable", 0.7, "deterministic",
                       f"Direct hardware access ({', '.join(hw)}) is reachable from the dispatch "
                       "path with no authorisation check, and the driver is not a PnP hardware driver.")
    cats = {f.get("category") for f in assessment.get("findings", [])}
    if "callback_tampering" in cats and small and not pnp and assessment.get("exposes_interface") \
            and not traits.get("device_acl"):
        return Verdict("vulnerable", 0.6, "deterministic",
                       "A small single-purpose driver that registers or removes kernel process/object "
                       "callbacks and exposes an unprotected user-mode device. This is the pattern of "
                       "drivers abused to blind or kill security software.")
    if len(sup) >= 2 and legacy and small and not traits.get("device_acl"):
        return Verdict("vulnerable", 0.65, "deterministic",
                       f"A small single-purpose driver exposes {', '.join(sup)} to its device-control "
                       "handler with no authorisation check and no device ACL.")
    if prim or sup:
        return Verdict("inconclusive", 0.5, "deterministic",
                       f"Dangerous capabilities ({', '.join(prim + sup)}) are reachable, but the driver "
                       "looks like a hardware function driver or a large subsystem, where this is "
                       "routinely legitimate. Review.")
    if _has_tier(assessment, "reachable"):
        return Verdict("not_vulnerable", 0.55, "deterministic",
                       "Dangerous capabilities are reachable only behind an authorisation check or "
                       "a device ACL.")
    if resolved or not assessment.get("findings"):
        return Verdict("not_vulnerable", 0.6, "deterministic",
                       "No dangerous capability is reachable from the driver's handlers without "
                       "an authorisation check.")
    return Verdict("inconclusive", 0.4, "deterministic",
                   "Capabilities were observed but the handlers could not be recovered, so "
                   "reachability is unknown. Run deep analysis or review manually.")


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

    # Default scope: the model arbitrates only where the rules abstain. Measured
    # on held-out drivers, letting it overrule committed rule verdicts lowered
    # strict accuracy (it clears real positives and flags routine Microsoft
    # drivers), while arbitrating the inconclusive ones adds recall. Set
    # GUARDIAN_LLM_SCOPE=all to let it decide everything.
    import os
    scope = os.environ.get("GUARDIAN_LLM_SCOPE", "inconclusive").strip().lower()
    if scope != "all" and base.verdict != "inconclusive":
        if cfg.llm.enabled:
            base.fallback_reason = ("AI not consulted: the rules already reached a "
                                    f"{base.verdict} verdict (AI arbitrates only inconclusive cases)")
        return base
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
