"""Capability engine: tiering rules, scoring, and path-evidence upgrades.

Inspections are constructed directly, so these tests pin the decision logic
without depending on any particular binary.
"""
from __future__ import annotations

from guardian.capabilities import assess, load_catalog
from guardian.capabilities.engine import apply_path_evidence
from guardian.capabilities.pe_inspect import ImportRef, PEInspection, _extract_strings


def insp(imports: list[str], devices=(), subsystem=1, dll="ntoskrnl.exe") -> PEInspection:
    return PEInspection(
        sha256="0" * 64, subsystem=subsystem, imported_dlls=[dll],
        imports=[ImportRef(dll=dll, name=n, iat_va=0x1000 + i * 8) for i, n in enumerate(imports)],
        device_names=list(devices))


def first_api(category: str) -> str:
    return sorted(load_catalog().categories[category].apis)[0]


def test_no_catalogued_imports_scores_zero():
    a = assess(insp(["IofCompleteRequest", "ExAllocatePool2"]))
    assert a.is_driver and a.findings == [] and a.risk_score == 0


def test_capability_without_interface_is_only_observed():
    a = assess(insp([first_api("physical_memory")]))
    assert [f.tier for f in a.findings] == ["observed"]
    assert a.risk_band in ("info", "low")


def test_static_evidence_never_exceeds_exposed():
    """Missing protection imports must not be read as 'unprotected'."""
    apis = [first_api(c) for c in load_catalog().categories if load_catalog().categories[c].apis]
    a = assess(insp(apis + ["IoCreateDevice", "IoCreateSymbolicLink"], devices=[r"\Device\Test"]))
    assert a.exposes_interface
    assert {f.tier for f in a.findings} == {"exposed"}
    assert a.risk_band not in ("high", "critical")


def test_known_vulnerable_overrides_tier():
    a = assess(insp([first_api("physical_memory"), "IoCreateDevice"]), known_vulnerable=True)
    assert a.findings[0].tier == "known_vulnerable"
    assert a.risk_band in ("high", "critical")


def test_evidence_points_at_import_slots():
    a = assess(insp([first_api("physical_memory"), "IoCreateDevice"]))
    locs = [e.location for e in a.findings[0].evidence]
    assert any(l and l.startswith("IAT:0x") for l in locs)
    assert all(e.id for e in a.findings[0].evidence)


def test_protections_are_recorded():
    a = assess(insp(["ProbeForRead", "ExGetPreviousMode", "IoCreateDeviceSecure"]))
    assert {"input_probing", "caller_mode_check", "secure_device_creation"} <= set(a.protections)


def test_unchecked_dispatch_path_upgrades_to_unprotected():
    api = first_api("physical_memory")
    a = assess(insp([api, "IoCreateDevice"], devices=[r"\Device\Test"]))
    before = a.risk_score
    apply_path_evidence(a, [{"category": "physical_memory", "api": api, "function": "DispatchIoctl",
                             "call_site": "0x140001234", "from_dispatch": True, "checks": []}])
    f = a.findings[0]
    assert f.tier == "unprotected" and f.evidence[0].kind == "ghidra"
    assert a.risk_score > before and a.risk_band in ("high", "critical")


def test_checked_dispatch_path_is_only_reachable():
    api = first_api("physical_memory")
    a = assess(insp([api, "IoCreateDevice"]))
    apply_path_evidence(a, [{"category": "physical_memory", "api": api, "function": "DispatchIoctl",
                             "call_site": "0x1", "from_dispatch": True,
                             "checks": ["privilege_check"]}])
    assert a.findings[0].tier == "reachable"


def test_path_not_from_dispatch_is_ignored():
    api = first_api("physical_memory")
    a = assess(insp([api, "IoCreateDevice"]))
    apply_path_evidence(a, [{"category": "physical_memory", "api": api, "function": "InitHardware",
                             "call_site": "0x1", "from_dispatch": False, "checks": []}])
    assert a.findings[0].tier == "exposed"


def test_many_moderate_findings_do_not_sum_to_critical():
    apis = [first_api(c) for c in load_catalog().categories if load_catalog().categories[c].apis] + ["IoCreateDevice"]
    a = assess(insp(apis))
    assert len(a.findings) >= 8 and a.risk_band != "critical"


def test_non_driver_gets_explicit_summary():
    a = assess(insp(["CreateFileW"], subsystem=3, dll="kernel32.dll"))
    assert not a.is_driver and "Not a kernel-mode driver" in a.summary


def test_wide_device_names_are_extracted(tmp_path):
    p = tmp_path / "d.bin"
    p.write_bytes(b"\x00" * 32 + "\\Device\\GuardTest".encode("utf-16-le") + b"\x00" * 32
                  + b"\\DosDevices\\AsciiName\x00")
    devices, _ = _extract_strings(p)
    assert "\\Device\\GuardTest" in devices and "\\DosDevices\\AsciiName" in devices


def test_sddl_classification():
    from guardian.capabilities.engine import classify_sddl
    assert classify_sddl([]) == "none"
    assert classify_sddl(["D:P(A;;GA;;;SY)(A;;GA;;;BA)"]) == "restrictive"
    assert classify_sddl(["D:P(A;;GA;;;WD)"]) == "permissive"
    assert classify_sddl(["D:P(A;;GR;;;WD)(A;;GA;;;SY)"]) == "restrictive"
