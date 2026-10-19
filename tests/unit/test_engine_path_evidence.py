"""apply_path_evidence: how code-level paths upgrade static findings."""
from __future__ import annotations

from guardian.capabilities.engine import apply_path_evidence, assess
from guardian.capabilities.pe_inspect import ImportRef, PEInspection


def _driver_with_physmem() -> PEInspection:
    insp = PEInspection(sha256="a" * 64, ok=True, subsystem=1)
    insp.imported_dlls = ["ntoskrnl.exe"]
    insp.imports = [
        ImportRef(dll="ntoskrnl.exe", name="MmMapIoSpace", iat_va=0x1000),
        ImportRef(dll="ntoskrnl.exe", name="IoCreateDevice", iat_va=0x1008),
    ]
    insp.device_names = [r"\Device\Foo"]
    return insp


def test_static_assessment_stops_at_exposed():
    a = assess(_driver_with_physmem())
    phys = next(f for f in a.findings if f.category == "physical_memory")
    assert phys.tier == "exposed"  # interface present, but no code-level proof
    assert a.exposes_interface


def test_unprotected_path_upgrades_and_adds_citable_evidence():
    a = assess(_driver_with_physmem())
    before = next(f for f in a.findings if f.category == "physical_memory").score
    apply_path_evidence(a, [{
        "category": "physical_memory", "api": "MmMapIoSpace",
        "function": "DispatchDeviceControl", "call_site": "0x14000",
        "from_dispatch": True, "checks": [],
    }])
    phys = next(f for f in a.findings if f.category == "physical_memory")
    assert phys.tier == "unprotected"
    assert phys.score > before
    ghidra_ev = [e for e in phys.evidence if (e.kind if hasattr(e, "kind") else e["kind"]) == "ghidra"]
    assert ghidra_ev and "no caller/privilege/input check" in (
        ghidra_ev[0].detail if hasattr(ghidra_ev[0], "detail") else ghidra_ev[0]["detail"])
    assert a.risk_band in ("high", "critical")


def test_summary_is_refreshed_after_upgrade():
    a = assess(_driver_with_physmem())
    assert "(exposed)" in a.summary
    apply_path_evidence(a, [{
        "category": "physical_memory", "api": "MmMapIoSpace",
        "function": "DispatchDeviceControl", "call_site": "0x14000",
        "from_dispatch": True, "checks": [],
    }])
    assert "(unprotected)" in a.summary
    assert f"{a.risk_score}/100 ({a.risk_band})" in a.summary


def test_checked_path_is_reachable_not_unprotected():
    a = assess(_driver_with_physmem())
    apply_path_evidence(a, [{
        "category": "physical_memory", "api": "MmMapIoSpace",
        "function": "DispatchDeviceControl", "call_site": "0x14000",
        "from_dispatch": True, "checks": ["input_probing", "privilege_check"],
    }])
    phys = next(f for f in a.findings if f.category == "physical_memory")
    assert phys.tier == "reachable"


def test_non_dispatch_path_is_ignored():
    a = assess(_driver_with_physmem())
    apply_path_evidence(a, [{
        "category": "physical_memory", "api": "MmMapIoSpace",
        "function": "InternalInit", "call_site": "0x9000",
        "from_dispatch": False, "checks": [],
    }])
    phys = next(f for f in a.findings if f.category == "physical_memory")
    assert phys.tier == "exposed"  # unchanged


def test_evidence_ids_are_unique_and_indexable():
    a = assess(_driver_with_physmem())
    apply_path_evidence(a, [{
        "category": "physical_memory", "api": "MmMapIoSpace",
        "function": "DispatchDeviceControl", "call_site": "0x14000",
        "from_dispatch": True, "checks": [],
    }])
    idx = a.evidence_index()
    assert idx  # every finding's evidence is addressable by id for LLM citation
    for f in a.findings:
        for e in f.evidence:
            eid = e.id if hasattr(e, "id") else e["id"]
            assert eid in idx
