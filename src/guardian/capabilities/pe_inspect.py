"""Stage-1 PE inspection: imports, exports, sections, strings, signature.

Cheap, deterministic, no Ghidra. This produces the raw observations that the
capability engine turns into findings, so everything here is an *observation*
with a location, never a conclusion.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional

INSPECT_VERSION = "5"

# Device-name and symbolic-link strings tell us a driver exposes an interface
# that user mode can open, which is the precondition for an IOCTL attack path.
DEVICE_RE = re.compile(rb"\\(?:Device|DosDevices|\?\?)\\[A-Za-z0-9_.\-]{2,60}")
# Kernel drivers almost always build device names from UNICODE_STRINGs, so the
# UTF-16LE form is the one that matters.
DEVICE_WIDE_RE = re.compile(
    rb"\\\x00(?:D\x00e\x00v\x00i\x00c\x00e\x00|D\x00o\x00s\x00D\x00e\x00v\x00i\x00c\x00e\x00s\x00|\?\x00\?\x00)"
    rb"\\\x00(?:[A-Za-z0-9_.\-]\x00){2,60}")
# Security descriptors hard-coded for the device (IoCreateDeviceSecure / WDF SDDL).
SDDL_ASCII_RE = re.compile(rb"D:(?:P|AI|PAI)?(?:\([A-Z]+;[A-Z]*;[A-Z0-9]*;[A-Z0-9-]*;[A-Z0-9-]*;[A-Z0-9-]+\))+")
SDDL_WIDE_RE = re.compile(
    rb"D\x00:\x00(?:(?:P|A\x00I|P\x00A\x00I)\x00)?(?:\(\x00(?:[A-Z0-9;-]\x00){8,40}\)\x00)+")
ASCII_RE = re.compile(rb"[\x20-\x7e]{6,200}")
WIDE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,200}")

MAX_STRINGS = 4000
MAX_STRING_BYTES = 4 * 1024 * 1024


@dataclass
class ImportRef:
    dll: str
    name: str
    # Virtual address of the IAT slot, so Ghidra findings can be correlated
    # with the import that produced them.
    iat_va: Optional[int] = None
    ordinal: Optional[int] = None


@dataclass
class PEInspection:
    sha256: str
    ok: bool = True
    error: Optional[str] = None
    machine: Optional[str] = None
    subsystem: Optional[int] = None
    is_dll: bool = False
    timestamp: int = 0
    image_base: int = 0
    entry_point: int = 0
    size: int = 0
    sections: list = field(default_factory=list)
    imports: list = field(default_factory=list)
    exports: list = field(default_factory=list)
    imported_dlls: list = field(default_factory=list)
    device_names: list = field(default_factory=list)
    strings_sample: list = field(default_factory=list)
    has_signature_dir: bool = False
    wdf_version: Optional[str] = None
    pdb_path: Optional[str] = None
    entropy_by_section: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)
    # Instruction-level analysis (see native.py): CPU-instruction sinks, recovered
    # IRP handlers and call-graph paths from them to catalogued sinks.
    native: Optional[dict] = None
    sddl_strings: list = field(default_factory=list)

    def as_dict(self) -> dict:
        return asdict(self)

    @property
    def import_names(self) -> set:
        return {i.name for i in self.imports}


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    import math
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in counts if c), 3)


def _find_sddl(path: Path) -> list[str]:
    data = path.read_bytes()[:MAX_STRING_BYTES]
    found = {m.group(0).decode("latin-1") for m in SDDL_ASCII_RE.finditer(data)}
    found |= {m.group(0).decode("utf-16-le", "replace") for m in SDDL_WIDE_RE.finditer(data)}
    return sorted(found)[:8]


def _extract_strings(path: Path, limit: int = MAX_STRINGS) -> tuple[list[str], list[str]]:
    """Return (device-interface strings, a bounded sample of other strings)."""
    data = path.read_bytes()[:MAX_STRING_BYTES]
    devices = {m.group(0).decode("latin-1") for m in DEVICE_RE.finditer(data)}
    devices |= {m.group(0).decode("utf-16-le", "replace") for m in DEVICE_WIDE_RE.finditer(data)}
    devices = sorted(devices)
    out: list[str] = []
    for m in ASCII_RE.finditer(data):
        out.append(m.group(0).decode("latin-1"))
        if len(out) >= limit:
            break
    for m in WIDE_RE.finditer(data):
        if len(out) >= limit:
            break
        out.append(m.group(0).decode("utf-16-le", "replace"))
    return devices, out


def inspect(path: Path, sha256: str) -> PEInspection:
    import pefile

    res = PEInspection(sha256=sha256, size=path.stat().st_size)
    try:
        pe = pefile.PE(str(path), fast_load=True)
    except Exception as e:
        res.ok = False
        res.error = f"{type(e).__name__}: {e}"
        return res
    try:
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
        ])
        oh = pe.OPTIONAL_HEADER
        res.machine = pefile.MACHINE_TYPE.get(pe.FILE_HEADER.Machine, str(pe.FILE_HEADER.Machine))
        res.subsystem = oh.Subsystem
        res.is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
        res.timestamp = pe.FILE_HEADER.TimeDateStamp
        res.image_base = oh.ImageBase
        res.entry_point = oh.AddressOfEntryPoint

        for s in pe.sections:
            name = s.Name.rstrip(b"\x00").decode("latin-1", "replace")
            res.sections.append({
                "name": name,
                "va": s.VirtualAddress,
                "vsize": s.Misc_VirtualSize,
                "raw_size": s.SizeOfRawData,
                "characteristics": s.Characteristics,
                "executable": bool(s.Characteristics & 0x20000000),
                "writable": bool(s.Characteristics & 0x80000000),
            })
            try:
                res.entropy_by_section[name] = _entropy(s.get_data()[:1024 * 256])
            except Exception:
                pass

        dlls: list[str] = []
        for attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
            for entry in getattr(pe, attr, []) or []:
                dll = (entry.dll or b"").decode("latin-1", "replace").lower()
                if dll:
                    dlls.append(dll)
                for imp in entry.imports or []:
                    nm = imp.name.decode("latin-1", "replace") if imp.name else None
                    res.imports.append(ImportRef(
                        dll=dll,
                        name=nm or f"ordinal_{imp.ordinal}",
                        iat_va=imp.address,
                        ordinal=imp.ordinal if not nm else None,
                    ))
        res.imported_dlls = sorted(set(dlls))

        for exp in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []) or []:
            if exp.name:
                res.exports.append(exp.name.decode("latin-1", "replace"))

        sec = getattr(oh, "DATA_DIRECTORY", [])
        if len(sec) > 4:
            res.has_signature_dir = sec[4].VirtualAddress != 0 and sec[4].Size != 0

        for dbg in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or []:
            pdb = getattr(getattr(dbg, "entry", None), "PdbFileName", None)
            if pdb:
                res.pdb_path = pdb.rstrip(b"\x00").decode("latin-1", "replace")
                break
    except Exception as e:
        res.warnings.append(f"partial parse: {type(e).__name__}: {e}")
    finally:
        pe.close()

    try:
        from .catalog import load_catalog
        from .native import analyze_native
        cat = load_catalog()
        apis = {a: c.key for c in cat.categories.values() for a in c.apis}
        checks = {a: p for p, v in cat.protections.items() for a in v}
        res.native = analyze_native(path, apis, checks).as_dict()
    except Exception as e:
        res.warnings.append(f"native analysis failed: {type(e).__name__}: {e}")

    try:
        res.device_names, strings = _extract_strings(path)
        res.strings_sample = strings[:600]
        res.sddl_strings = _find_sddl(path)
        for s in strings:
            m = re.search(r"WdfLdr|KmdfLibrary.*?(\d+\.\d+)|WDF_\w+", s)
            if m and m.lastindex:
                res.wdf_version = m.group(1)
                break
    except Exception as e:
        res.warnings.append(f"string extraction failed: {type(e).__name__}: {e}")
    return res
