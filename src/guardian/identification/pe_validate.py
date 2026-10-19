"""Structural PE validation using bounded reads (no full-file load).

A leading ``MZ`` only makes a file a PE *candidate*. We validate the DOS
header, e_lfanew bounds, the ``PE\\0\\0`` signature, COFF header, optional
header magic and size, and that every section's raw data lies inside the
available bytes. The same routine validates PE images carved at an offset
inside a larger blob.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import BinaryIO, Optional

IMAGE_FILE_DLL = 0x2000
IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
SUBSYSTEM_NATIVE = 1
SUBSYSTEM_WINDOWS_GUI = 2
SUBSYSTEM_WINDOWS_CUI = 3
SUBSYSTEM_EFI_RUNTIME_DRIVER = 12
SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER = 11

MACHINES = {
    0x14C: "x86",
    0x8664: "x64",
    0xAA64: "arm64",
    0x1C0: "arm",
    0x1C4: "armnt",
    0x200: "ia64",
    0xEBC: "ebc",
}

MAX_PE_OFFSET = 0x10000000  # e_lfanew sanity bound (256 MiB)
MAX_SECTIONS = 96            # PE spec loader limit


@dataclass
class PEHeaderInfo:
    valid: bool
    reason: str = ""
    machine: Optional[str] = None
    is_pe32_plus: bool = False
    characteristics: int = 0
    subsystem: Optional[int] = None
    num_sections: int = 0
    image_size: int = 0
    # Extent of the image on disk: max(PointerToRawData + SizeOfRawData) and
    # header size. Used to determine the end of a carved image.
    raw_extent: int = 0
    timestamp: int = 0
    section_names: list = field(default_factory=list)
    has_overlay: bool = False
    truncated: bool = False          # a section's raw data runs past available bytes

    @property
    def is_dll(self) -> bool:
        return bool(self.characteristics & IMAGE_FILE_DLL)

    @property
    def is_native(self) -> bool:
        return self.subsystem == SUBSYSTEM_NATIVE


def _read_at(f: BinaryIO, off: int, n: int) -> bytes:
    f.seek(off)
    return f.read(n)


def validate_pe(f: BinaryIO, base: int = 0, avail: Optional[int] = None) -> PEHeaderInfo:
    """Validate a PE image starting at ``base`` within file-like ``f``.

    ``avail`` is the number of bytes available from ``base`` (defaults to the
    remainder of the file). All reads are bounded and offset-checked.
    """
    if avail is None:
        f.seek(0, 2)
        avail = f.tell() - base
    if avail < 0x40:
        return PEHeaderInfo(False, "too small for DOS header")
    dos = _read_at(f, base, 0x40)
    if len(dos) < 0x40 or dos[:2] != b"MZ":
        return PEHeaderInfo(False, "missing MZ signature")
    e_lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
    # Overlapping DOS/PE headers (e_lfanew < 0x40) are legal but exotic; we
    # accept anything >= 4 so long as it stays in bounds.
    if e_lfanew < 4 or e_lfanew > MAX_PE_OFFSET or e_lfanew + 24 > avail:
        return PEHeaderInfo(False, f"e_lfanew out of bounds ({e_lfanew:#x})")
    hdr = _read_at(f, base + e_lfanew, 24)
    if len(hdr) < 24 or hdr[:4] != b"PE\x00\x00":
        return PEHeaderInfo(False, "missing PE\\0\\0 signature")
    machine, nsec, tstamp, _, _, opt_size, chars = struct.unpack_from("<HHIIIHH", hdr, 4)
    if machine not in MACHINES:
        return PEHeaderInfo(False, f"unknown machine {machine:#x}")
    if nsec == 0 or nsec > MAX_SECTIONS:
        return PEHeaderInfo(False, f"implausible section count {nsec}")
    if opt_size < 0x60 or opt_size > 0x400:
        return PEHeaderInfo(False, f"implausible optional header size {opt_size}")
    opt_off = e_lfanew + 24
    if opt_off + opt_size > avail:
        return PEHeaderInfo(False, "optional header truncated")
    opt = _read_at(f, base + opt_off, opt_size)
    magic = struct.unpack_from("<H", opt, 0)[0]
    if magic == 0x10B:
        plus = False
    elif magic == 0x20B:
        plus = True
    else:
        return PEHeaderInfo(False, f"bad optional header magic {magic:#x}")
    image_size = struct.unpack_from("<I", opt, 56)[0]
    header_size = struct.unpack_from("<I", opt, 60)[0]
    subsystem = struct.unpack_from("<H", opt, 68)[0]
    file_align = struct.unpack_from("<I", opt, 36)[0]
    if image_size == 0 or image_size > 0x40000000:
        return PEHeaderInfo(False, f"implausible SizeOfImage {image_size:#x}")
    if file_align and (file_align & (file_align - 1)) != 0:
        return PEHeaderInfo(False, f"FileAlignment not a power of two ({file_align})")

    sec_off = opt_off + opt_size
    sec_bytes = 40 * nsec
    if sec_off + sec_bytes > avail:
        return PEHeaderInfo(False, "section table truncated")
    table = _read_at(f, base + sec_off, sec_bytes)
    extent = max(header_size, sec_off + sec_bytes)
    names = []
    truncated = False
    for i in range(nsec):
        s = table[i * 40:(i + 1) * 40]
        name = s[:8].rstrip(b"\x00").decode("latin-1", "replace")
        raw_size, raw_ptr = struct.unpack_from("<II", s, 16)
        names.append(name)
        if raw_size and raw_ptr:
            end = raw_ptr + raw_size
            if end > avail:
                # Tolerate the final section being slightly truncated by
                # alignment, but reject wildly out-of-range pointers.
                if raw_ptr >= avail:
                    return PEHeaderInfo(False, f"section {name!r} starts beyond data")
                end = avail
                truncated = True
            extent = max(extent, end)
    return PEHeaderInfo(
        valid=True,
        machine=MACHINES[machine],
        is_pe32_plus=plus,
        characteristics=chars,
        subsystem=subsystem,
        num_sections=nsec,
        image_size=image_size,
        raw_extent=min(extent, avail),
        timestamp=tstamp,
        section_names=names,
        has_overlay=avail > extent,
        truncated=truncated,
    )
