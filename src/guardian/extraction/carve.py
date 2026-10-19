"""Embedded PE recovery by structural carving.

Not every ``MZ`` is a PE. For each occurrence (offset > 0) we apply a cheap
prefilter (e_lfanew -> ``PE\\0\\0``) and then full header validation at that
offset. The carved length is the validated raw extent (headers + section raw
data). Carved outputs are labelled as *recovered* artifacts: they may lack an
overlay or be truncated, and their confidence is recorded.

The host file is memory-mapped, so multi-GB inputs are never read into RAM.
Nested PEs inside a carved PE are found when the carved output is itself
processed at the next depth, which preserves provenance.
"""
from __future__ import annotations

import mmap
import struct
import time
from pathlib import Path

from ..config import get_config
from ..identification import FileKind, Identification, validate_pe
from .base import ExtractedMember, ExtractResult
from .safety import ExtractionBudget

MIN_CARVE_BYTES = 1024
CARVE_KINDS = {FileKind.PE, FileKind.PE_INVALID, FileKind.UNKNOWN}


class _MMapReader:
    """Minimal file-like view over an mmap for validate_pe()."""

    def __init__(self, mm: mmap.mmap):
        self.mm = mm
        self.pos = 0

    def seek(self, off: int, whence: int = 0) -> int:
        self.pos = off if whence == 0 else (len(self.mm) + off if whence == 2 else self.pos + off)
        return self.pos

    def tell(self) -> int:
        return self.pos

    def read(self, n: int) -> bytes:
        b = self.mm[self.pos:self.pos + n]
        self.pos += len(b)
        return b


def find_embedded_pes(path: Path, max_candidates: int) -> tuple[list[dict], int]:
    """Return (validated candidates, number of raw MZ hits examined)."""
    found: list[dict] = []
    hits = 0
    size = path.stat().st_size
    if size < 2 * MIN_CARVE_BYTES:
        return found, 0
    with open(path, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        r = _MMapReader(mm)
        claimed: list[tuple[int, int]] = []
        pos = mm.find(b"MZ", 1)
        while pos != -1 and len(found) < max_candidates:
            hits += 1
            # Cheap prefilter before full validation.
            if pos + 0x40 <= size:
                e_lfanew = struct.unpack_from("<I", mm, pos + 0x3C)[0]
                pe_at = pos + e_lfanew
                if 4 <= e_lfanew < 0x10000 and pe_at + 4 <= size and mm[pe_at:pe_at + 4] == b"PE\x00\x00":
                    inside = any(a <= pos < b for a, b in claimed)
                    if not inside:
                        info = validate_pe(r, pos, size - pos)
                        if info.valid and info.raw_extent >= MIN_CARVE_BYTES:
                            found.append({
                                "offset": pos,
                                "length": info.raw_extent,
                                "machine": info.machine,
                                "subsystem": info.subsystem,
                                "is_dll": info.is_dll,
                                "sections": info.num_sections,
                                "confidence": "medium" if info.truncated else "high",
                            })
                            claimed.append((pos, pos + info.raw_extent))
            pos = mm.find(b"MZ", pos + 2)
    return found, hits


class PECarver:
    name = "carve-pe"

    def can_handle(self, src: Path, ident: Identification) -> bool:
        return ident.kind in CARVE_KINDS and ident.size >= 2 * MIN_CARVE_BYTES

    def extract(self, src: Path, ident: Identification, out_dir: Path,
                budget: ExtractionBudget) -> ExtractResult:
        t0 = time.monotonic()
        lim = get_config().limits
        res = ExtractResult(method="carve-pe")
        cands, hits = find_embedded_pes(src, lim.max_carve_candidates)
        if len(cands) >= lim.max_carve_candidates:
            res.warnings.append(f"carve candidate limit ({lim.max_carve_candidates}) reached; remaining offsets skipped")
            res.partial = True
        if not cands:
            res.ok = True
            res.duration_s = time.monotonic() - t0
            return res
        budget.preflight(sum(c["length"] for c in cands), [c["length"] for c in cands], ident.size)
        out_dir.mkdir(parents=True, exist_ok=True)
        with open(src, "rb") as fh:
            for c in cands:
                label = f"carved@{c['offset']:#x}+{c['length']:#x}"
                dest = out_dir / f"carved_{c['offset']:08x}.bin"
                fh.seek(c["offset"])
                remaining = c["length"]
                with open(dest, "wb") as out:
                    while remaining > 0:
                        chunk = fh.read(min(remaining, 1024 * 1024))
                        if not chunk:
                            break
                        out.write(chunk)
                        remaining -= len(chunk)
                budget.account(c["length"])
                res.members.append(ExtractedMember(dest, label, source_offset=c["offset"]))
                if c["confidence"] != "high":
                    res.warnings.append(f"{label}: image appears truncated (confidence {c['confidence']})")
        res.duration_s = time.monotonic() - t0
        res.method = f"carve-pe ({hits} MZ hits, {len(cands)} validated)"
        return res
