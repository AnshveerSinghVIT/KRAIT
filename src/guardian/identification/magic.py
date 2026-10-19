"""Content-based file identification (magic bytes + structural checks).

Extensions are recorded only to flag mismatches; classification is driven by
content. Only the first 64 KiB (plus targeted PE header reads) are examined.
"""
from __future__ import annotations

import enum
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .pe_validate import validate_pe, PEHeaderInfo, SUBSYSTEM_NATIVE

HEAD_BYTES = 64 * 1024


class FileKind(str, enum.Enum):
    PE = "pe"
    PE_INVALID = "pe_invalid"      # starts with MZ but fails validation
    ZIP = "zip"
    SEVENZIP = "7z"
    RAR = "rar"
    CAB = "cab"
    GZIP = "gzip"
    BZIP2 = "bzip2"
    XZ = "xz"
    TAR = "tar"
    OLE = "ole"                    # OLE compound file: MSI, MSP, DOC...
    ISO = "iso"
    WIM = "wim"
    INF = "inf"
    CAT = "cat"                    # driver catalog (PKCS#7)
    TEXT = "text"
    UNKNOWN = "unknown"
    EMPTY = "empty"


# Containers we will try to unpack.
CONTAINER_KINDS = {
    FileKind.ZIP, FileKind.SEVENZIP, FileKind.RAR, FileKind.CAB,
    FileKind.GZIP, FileKind.BZIP2, FileKind.XZ, FileKind.TAR,
    FileKind.OLE, FileKind.ISO, FileKind.WIM,
}

# Extensions we treat as "claiming" a given kind, for mismatch reporting.
EXT_CLAIMS = {
    ".sys": FileKind.PE, ".exe": FileKind.PE, ".dll": FileKind.PE,
    ".drv": FileKind.PE, ".efi": FileKind.PE, ".ocx": FileKind.PE,
    ".cpl": FileKind.PE, ".scr": FileKind.PE,
    ".zip": FileKind.ZIP, ".jar": FileKind.ZIP, ".7z": FileKind.SEVENZIP,
    ".rar": FileKind.RAR, ".cab": FileKind.CAB, ".gz": FileKind.GZIP,
    ".tgz": FileKind.GZIP, ".bz2": FileKind.BZIP2, ".xz": FileKind.XZ,
    ".tar": FileKind.TAR, ".msi": FileKind.OLE, ".msp": FileKind.OLE,
    ".iso": FileKind.ISO, ".wim": FileKind.WIM, ".inf": FileKind.INF,
    ".cat": FileKind.CAT,
}


@dataclass
class Identification:
    kind: FileKind
    size: int
    description: str = ""
    pe: Optional[PEHeaderInfo] = None
    extension: str = ""
    extension_mismatch: bool = False
    # True when this looks like a kernel-mode driver (native subsystem PE)
    driver_like: bool = False
    notes: list = field(default_factory=list)

    @property
    def is_container(self) -> bool:
        return self.kind in CONTAINER_KINDS


def _is_tar(head: bytes) -> bool:
    return len(head) >= 262 and head[257:262] == b"ustar"


def _is_iso(f, size: int) -> bool:
    # ISO-9660 primary volume descriptor at sector 16 (offset 0x8001).
    if size < 0x8006:
        return False
    f.seek(0x8001)
    return f.read(5) == b"CD001"


def _looks_text(head: bytes) -> bool:
    if not head:
        return False
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return True
    sample = head[:4096]
    if b"\x00" in sample:
        return False
    printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(sample) > 0.95


def _is_inf(head: bytes) -> bool:
    try:
        if head[:2] == b"\xff\xfe":
            txt = head.decode("utf-16-le", "ignore")
        else:
            txt = head.decode("latin-1", "ignore")
    except Exception:
        return False
    low = txt.lower()
    return "[version]" in low and ("signature" in low)


def identify(path: os.PathLike | str) -> Identification:
    p = Path(path)
    size = p.stat().st_size
    ext = p.suffix.lower()
    if size == 0:
        return Identification(FileKind.EMPTY, 0, "empty file", extension=ext)
    with open(p, "rb") as f:
        head = f.read(HEAD_BYTES)
        kind, desc, pe = _classify(f, head, size)
    ident = Identification(kind, size, desc, pe=pe, extension=ext)
    claim = EXT_CLAIMS.get(ext)
    if claim is not None and claim != kind and not (claim == FileKind.PE and kind == FileKind.PE_INVALID):
        ident.extension_mismatch = True
        ident.notes.append(f"extension {ext} suggests {claim.value} but content is {kind.value}")
    if kind == FileKind.PE and claim is None and ext != ".mui":
        ident.notes.append("PE content without a PE extension" if not ext else f"PE content with extension {ext}")
        if ext:
            ident.extension_mismatch = True
    if pe is not None and pe.valid:
        ident.driver_like = pe.subsystem == SUBSYSTEM_NATIVE or pe.subsystem in (11, 12)
    return ident


def _classify(f, head: bytes, size: int):
    if head[:2] == b"MZ":
        info = validate_pe(f, 0, size)
        if info.valid:
            kind_desc = "PE32+" if info.is_pe32_plus else "PE32"
            role = "driver" if info.subsystem == SUBSYSTEM_NATIVE else ("dll" if info.is_dll else "exe")
            return FileKind.PE, f"{kind_desc} {info.machine} {role}", info
        return FileKind.PE_INVALID, f"MZ header but invalid PE: {info.reason}", info
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return FileKind.ZIP, "ZIP archive", None
    if head[:6] == b"7z\xbc\xaf\x27\x1c":
        return FileKind.SEVENZIP, "7-Zip archive", None
    if head[:7] == b"Rar!\x1a\x07\x00" or head[:8] == b"Rar!\x1a\x07\x01\x00":
        return FileKind.RAR, "RAR archive", None
    if head[:4] == b"MSCF":
        return FileKind.CAB, "Microsoft Cabinet", None
    if head[:2] == b"\x1f\x8b":
        return FileKind.GZIP, "gzip stream", None
    if head[:3] == b"BZh":
        return FileKind.BZIP2, "bzip2 stream", None
    if head[:6] == b"\xfd7zXZ\x00":
        return FileKind.XZ, "xz stream", None
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return FileKind.OLE, "OLE compound file (MSI/MSP/legacy Office)", None
    if head[:8] == b"MSWIM\x00\x00\x00":
        return FileKind.WIM, "Windows Imaging (WIM)", None
    if _is_tar(head):
        return FileKind.TAR, "POSIX tar archive", None
    if _is_iso(f, size):
        return FileKind.ISO, "ISO-9660 image", None
    # Driver catalogs are DER-encoded PKCS#7 (SEQUENCE, then OID 1.2.840.113549.1.7.2)
    if head[:1] == b"\x30" and b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02" in head[:64]:
        return FileKind.CAT, "PKCS#7 signed data (catalog)", None
    if _is_inf(head):
        return FileKind.INF, "Windows setup INF", None
    if _looks_text(head):
        return FileKind.TEXT, "text", None
    return FileKind.UNKNOWN, "unrecognised binary data", None
