"""Capability extraction and deterministic risk assessment.

The engine never concludes "vulnerable" from an import alone. Each finding
carries an evidence list with concrete locations, and a confidence tier:

  observed            - the capability is present in the binary (static)
  exposed             - observed AND the driver exposes a user-mode
                        interface (static)
  reachable           - code analysis shows the capability is called from
                        the device-control dispatch path (Ghidra)
  unprotected         - reachable AND no caller/privilege/input check was
                        found on that path (Ghidra)
  known_vulnerable    - an external source (YARA rule / hash list) says so

Static analysis stops at 'exposed'. The two upper tiers need code-level
evidence, supplied through apply_path_evidence().
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, asdict
from typing import Optional

from .catalog import Catalog, load_catalog
from .pe_inspect import PEInspection

ENGINE_VERSION = "4"

# An analyst-reviewed identity match needs no capability evidence to matter:
# the driver itself is the problem (it can be loaded for kernel access), so it
# gets its own finding at full category weight.
KNOWN_VULNERABLE_CATEGORY = "known_vulnerable_driver"
KNOWN_VULNERABLE_WEIGHT = 40

# Multiplier on a category weight (max 40). x2 maps a fully unprotected
# top-weight capability to 80 = critical. Exposed-but-access-controlled stays
# low: access control is exactly what separates a normal driver from BYOVD.
TIER_SCORE = {"observed": 0.15, "exposed": 0.3, "reachable": 0.6,
              "unprotected": 1.0, "known_vulnerable": 1.25}
SCORE_SCALE = 2.0

SEVERITY_BANDS = [(80, "critical"), (55, "high"), (30, "medium"), (10, "low"), (0, "info")]


@dataclass
class Evidence:
    """One concrete observation. ``id`` is cited by the LLM stage."""
    id: str
    kind: str                 # import | string | section | export | ghidra | yara
    detail: str
    location: Optional[str] = None

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class Finding:
    category: str
    title: str
    tier: str
    severity: str
    score: float
    description: str
    rationale: str
    evidence: list = field(default_factory=list)
    protections_seen: list = field(default_factory=list)
    reachable_paths: list = field(default_factory=list)

    def as_dict(self) -> dict:
        d = asdict(self)
        d["evidence"] = [e.as_dict() if isinstance(e, Evidence) else e for e in self.evidence]
        return d


@dataclass
class Assessment:
    sha256: str
    engine_version: str = ENGINE_VERSION
    catalog_version: str = "1"
    risk_score: int = 0
    risk_band: str = "info"
    is_driver: bool = False
    exposes_interface: bool = False
    device_names: list = field(default_factory=list)
    protections: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    summary: str = ""
    notes: list = field(default_factory=list)
    # Driver-level facts the verdict reasons about: how handlers were recovered,
    # whether the device carries an ACL, whether the driver is PnP-bound.
    traits: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        d = asdict(self)
        d["findings"] = [f.as_dict() if isinstance(f, Finding) else f for f in self.findings]
        return d

    def evidence_index(self) -> dict:
        idx = {}
        for f in self.findings:
            for e in f.evidence:
                ev = e if isinstance(e, Evidence) else Evidence(**e)
                idx[ev.id] = ev
        return idx


def _ev_id(kind: str, detail: str) -> str:
    return f"{kind[:3]}-{hashlib.sha1(detail.encode()).hexdigest()[:6]}"


_BROAD_ACCOUNTS = {"WD", "BU", "AU", "IU", "NU", "S-1-1-0", "S-1-5-32-545", "S-1-5-11", "S-1-5-4"}


def classify_sddl(sddl_strings) -> str:
    """'restrictive' if every allow-ACE targets privileged accounts, 'permissive'
    if any grants write/all rights to a broad group, 'none' if no SDDL found."""
    import re
    if not sddl_strings:
        return "none"
    permissive = False
    for s in sddl_strings:
        for ace in re.findall(r"\(([^)]*)\)", s):
            f = ace.split(";")
            if len(f) < 6 or f[0] != "A":
                continue
            rights, acct = f[2], f[5]
            read_only = rights in ("GR", "FR", "")
            if acct in _BROAD_ACCOUNTS and not read_only:
                permissive = True
    return "permissive" if permissive else "restrictive"


def _band(score: float) -> str:
    for threshold, name in SEVERITY_BANDS:
        if score >= threshold:
            return name
    return "info"


def assess(insp: PEInspection, catalog: Optional[Catalog] = None,
           known_vulnerable: bool = False, yara_matches: Optional[list] = None,
           known_vulnerable_rules: Optional[list] = None) -> Assessment:
    """Assess one inspected binary.

    ``yara_matches`` lists every matching rule (informational). When
    ``known_vulnerable`` is set, ``known_vulnerable_rules`` names the
    authoritative rules responsible, each becoming a citable evidence item.
    """
    cat = catalog or load_catalog()
    a = Assessment(sha256=insp.sha256, catalog_version=cat.version)

    if not insp.ok:
        a.notes.append(f"PE inspection failed: {insp.error}")
        return a

    a.is_driver = insp.subsystem == 1 or any(
        d.endswith(".sys") or d in ("ntoskrnl.exe", "hal.dll") for d in insp.imported_dlls)
    a.device_names = insp.device_names

    # --- does user mode have a way in? ------------------------------------
    interface_ev: list[Evidence] = []
    for imp in insp.imports:
        if imp.name.lower() in cat.caller_context:
            interface_ev.append(Evidence(
                _ev_id("import", imp.name), "import",
                f"imports {imp.name} ({imp.dll})",
                f"IAT:{imp.iat_va:#x}" if imp.iat_va else imp.dll))
    for dev in insp.device_names[:12]:
        interface_ev.append(Evidence(_ev_id("string", dev), "string",
                                     f"device path string {dev}", "strings"))
    a.exposes_interface = bool(interface_ev)

    # --- access-control signals -------------------------------------------
    protections: dict[str, list[Evidence]] = {}
    for imp in insp.imports:
        for prot in cat.protections_for(imp.name):
            protections.setdefault(prot, []).append(Evidence(
                _ev_id("import", imp.name), "import",
                f"imports {imp.name}",
                f"IAT:{imp.iat_va:#x}" if imp.iat_va else imp.dll))
    a.protections = sorted(protections)

    # --- device ACL ---------------------------------------------------------
    sddl = classify_sddl(insp.sddl_strings)
    secure_api = "secure_device_creation" in protections
    native = insp.native or {}
    slots = {h.get("slot") for h in native.get("handlers", []) if h.get("slot") is not None}
    a.traits = {
        "device_acl": bool(secure_api or sddl == "restrictive"),
        "sddl": sddl,
        "dispatch_kind": native.get("dispatch_kind", "none"),
        "native_ok": bool(native.get("ok")),
        "handler_slots": sorted(slots),
        "pnp_bound": bool(native.get("pnp_bound")),
        "functions": int(native.get("functions") or 0),
        "slot_count": len(native.get("registered_slots") or []),
    }

    # --- capability findings -----------------------------------------------
    by_category: dict[str, list[Evidence]] = {}
    for s in native.get("asm_sites", []):
        if s["category"] not in cat.categories:
            continue
        by_category.setdefault(s["category"], []).append(Evidence(
            _ev_id("asm", f"{s['mnemonic']}@{s['va']}"), "asm",
            f"{s['mnemonic']} instruction in {s['function']} (not visible in the import table)",
            f"VA:{s['va']}"))
    for imp in insp.imports:
        c = cat.category_for(imp.name)
        if c is None:
            continue
        by_category.setdefault(c.key, []).append(Evidence(
            _ev_id("import", f"{imp.dll}!{imp.name}"), "import",
            f"imports {imp.name} ({imp.dll})",
            f"IAT:{imp.iat_va:#x}" if imp.iat_va else imp.dll))

    # Static evidence can show a capability and an interface, but NOT that the
    # interface is unprotected: drivers commonly secure devices via INF SDDL,
    # registry security or FILE_DEVICE_SECURE_OPEN, none of which is an import.
    # Measured on 470 inbox drivers, inferring "unprotected" from missing
    # imports flagged 14% of them critical. So 'reachable'/'unprotected' are
    # set only by code-level (Ghidra) path evidence; see apply_path_evidence().
    total = 0.0
    for key, evidence in by_category.items():
        c = cat.categories[key]
        if known_vulnerable:
            tier = "known_vulnerable"
        elif a.exposes_interface:
            tier = "exposed"
        else:
            tier = "observed"

        score = c.weight * TIER_SCORE[tier] * SCORE_SCALE
        ev = evidence[:10] + (interface_ev[:3] if tier != "observed" else [])
        f = Finding(
            category=key,
            title=c.title,
            tier=tier,
            severity=_band(score),
            score=round(score, 1),
            description=c.description,
            rationale=c.rationale,
            evidence=ev,
            protections_seen=sorted(protections),
        )
        if tier == "observed":
            f.rationale += (" No user-mode interface was found in this binary, so the capability "
                            "may be internal to the driver's own hardware handling.")
        a.findings.append(f)

    if known_vulnerable:
        rules = known_vulnerable_rules or []
        kv_ev = [Evidence(_ev_id("yara", r), "yara", f"matched reviewed detection rule {r}",
                          "rules/accepted") for r in rules]
        if not kv_ev:
            kv_ev = [Evidence(_ev_id("yara", "known_vulnerable"), "yara",
                              "flagged known-vulnerable by an external source", None)]
        score = KNOWN_VULNERABLE_WEIGHT * TIER_SCORE["known_vulnerable"] * SCORE_SCALE
        a.findings.append(Finding(
            category=KNOWN_VULNERABLE_CATEGORY,
            title="Known vulnerable driver",
            tier="known_vulnerable",
            severity=_band(score),
            score=round(min(score, 100.0), 1),
            description="An analyst-reviewed detection rule identifies this binary as a "
                        "known-vulnerable or known-bad driver.",
            rationale="Known-vulnerable signed drivers are loaded to obtain kernel access "
                      "(bring-your-own-vulnerable-driver). Block it by hash or certificate "
                      "regardless of what its capability evidence shows.",
            evidence=kv_ev + interface_ev[:3],
            protections_seen=sorted(protections),
        ))

    # Writable+executable sections are a packing/obfuscation signal, not a
    # capability, so they are reported but weighted lightly.
    for s in insp.sections:
        if s["executable"] and s["writable"]:
            a.notes.append(f"section {s['name']} is both writable and executable")
            total += 5

    # Worst finding dominates; others add diminishing weight. Summing would let
    # a large, benign driver with many routine capabilities reach "critical".
    a.findings.sort(key=lambda f: -f.score)
    scores = [f.score for f in a.findings]
    if scores:
        total += scores[0]
        if len(scores) > 1:
            total += 0.35 * scores[1]
        total += 0.1 * sum(scores[2:])
    a.risk_score = max(0, min(100, int(round(total))))
    a.risk_band = _band(a.risk_score)
    a.summary = _summarize(a, insp)
    if yara_matches:
        a.notes.append(f"YARA matches: {', '.join(yara_matches)}")
    return a


def _summarize(a: Assessment, insp: Optional[PEInspection]) -> str:
    if not a.is_driver:
        return "Not a kernel-mode driver; no driver capability assessment performed."
    if not a.findings:
        return ("Kernel driver with no catalogued high-risk capabilities in its imports. "
                "Static imports alone cannot rule out dynamically resolved APIs.")
    top = a.findings[0]
    iface = ("exposes a user-mode interface" if a.exposes_interface
             else "no user-mode interface found in static strings/imports")
    prot = (f"access-control signals present ({', '.join(a.protections)})"
            if a.protections else "no access-control signals found")
    return (f"Kernel driver with {len(a.findings)} capability categories; highest is "
            f"{top.title.lower()} ({top.tier}). Driver {iface}; {prot}. "
            f"Deterministic risk {a.risk_score}/100 ({a.risk_band}).")


def _rescore(a: Assessment) -> None:
    a.findings.sort(key=lambda f: -f.score)
    scores = [f.score for f in a.findings]
    total = 5.0 * sum(1 for n in a.notes if "writable and executable" in n)
    if scores:
        total += scores[0] + (0.35 * scores[1] if len(scores) > 1 else 0) + 0.1 * sum(scores[2:])
    a.risk_score = max(0, min(100, int(round(total))))
    a.risk_band = _band(a.risk_score)


def apply_path_evidence(a: Assessment, paths: list[dict], catalog: Optional[Catalog] = None) -> Assessment:
    """Upgrade findings using code-level path evidence from Ghidra.

    Each path dict: {category, api, function, call_site, from_dispatch: bool,
    checks: [protection names seen on the path]}. A finding becomes
    'reachable' if any path reaches it from the dispatch routine, and
    'unprotected' if at least one such path has no checks at all.
    """
    cat = catalog or load_catalog()
    by_cat = {f.category: f for f in a.findings}
    for p in paths:
        f = by_cat.get(p.get("category"))
        if f is None or f.tier == "known_vulnerable" or not p.get("from_dispatch"):
            continue
        if a.traits.get("device_acl"):
            # IoCreateDeviceSecure / a restrictive SDDL protects every path to the device.
            p = dict(p, checks=sorted(set(p.get("checks") or []) | {"device_acl"}))
        f.reachable_paths.append(p)
        ev = Evidence(_ev_id("ghidra", f"{p.get('function')}->{p.get('api')}@{p.get('call_site')}"),
                      "ghidra",
                      f"{p.get('api')} called from dispatch path via {p.get('function')}"
                      + (f"; checks on path: {', '.join(p['checks'])}" if p.get("checks")
                         else "; no caller/privilege/input check found on path"),
                      p.get("call_site"))
        f.evidence.insert(0, ev)
        new_tier = "unprotected" if not p.get("checks") else "reachable"
        if TIER_SCORE[new_tier] > TIER_SCORE[f.tier]:
            f.tier = new_tier
            f.score = round(cat.categories[f.category].weight * TIER_SCORE[new_tier] * SCORE_SCALE, 1)
            f.severity = _band(f.score)
    _rescore(a)
    a.summary = _summarize(a, None)  # the static summary no longer matches the new tiers
    return a
