"""Pure-Python fallback extractors (zip, tar, gzip, bzip2, xz).

Used when 7-Zip is unavailable or declines a format. Members are streamed in
bounded chunks, so a lying header (declared size << real size) still cannot
exceed the per-file cap.
"""
from __future__ import annotations

import bz2
import gzip
import lzma
import tarfile
import time
import zipfile
from pathlib import Path

from ..config import get_config
from ..identification import FileKind, Identification
from .base import ExtractedMember, ExtractResult
from .safety import ExtractionBudget, LimitExceeded, member_path_is_safe, is_within

CHUNK = 1024 * 1024


def _bounded_copy(src_fh, dst: Path, cap: int) -> int:
    n = 0
    with open(dst, "wb") as out:
        while True:
            chunk = src_fh.read(CHUNK)
            if not chunk:
                break
            n += len(chunk)
            if n > cap:
                out.close()
                dst.unlink(missing_ok=True)
                raise LimitExceeded("max_extracted_file_bytes", f"{dst.name} exceeded {cap} bytes while streaming", "container")
            out.write(chunk)
    return n


def _safe_dest(out_dir: Path, name: str) -> Path | None:
    ok, _ = member_path_is_safe(name)
    if not ok:
        return None
    dest = out_dir / name.replace("\\", "/")
    # resolve() works on not-yet-existing paths, so this catches anything the
    # lexical check missed (e.g. odd separators).
    return dest if is_within(out_dir, dest) else None


class StdlibExtractor:
    name = "stdlib"
    KINDS = {FileKind.ZIP, FileKind.TAR, FileKind.GZIP, FileKind.BZIP2, FileKind.XZ}

    def can_handle(self, src: Path, ident: Identification) -> bool:
        return ident.kind in self.KINDS

    def extract(self, src: Path, ident: Identification, out_dir: Path,
                budget: ExtractionBudget) -> ExtractResult:
        t0 = time.monotonic()
        out_dir.mkdir(parents=True, exist_ok=True)
        try:
            if ident.kind == FileKind.ZIP:
                res = self._zip(src, ident, out_dir, budget)
            elif ident.kind == FileKind.TAR:
                res = self._tar(src, ident, out_dir, budget)
            else:
                res = self._stream(src, ident, out_dir, budget)
        except LimitExceeded:
            raise
        except Exception as e:
            res = ExtractResult(method=f"stdlib-{ident.kind.value}", ok=False, errors=[f"{type(e).__name__}: {e}"])
        res.duration_s = time.monotonic() - t0
        return res

    def _zip(self, src, ident, out_dir, budget) -> ExtractResult:
        res = ExtractResult(method="stdlib-zip")
        cap = get_config().limits.max_extracted_file_bytes
        with zipfile.ZipFile(src) as zf:
            infos = [i for i in zf.infolist() if not i.is_dir()]
            if any(i.flag_bits & 0x1 for i in infos):
                res.encrypted = True
                res.ok = False
                res.errors.append("zip contains encrypted members")
                return res
            for i in infos:
                ok, why = member_path_is_safe(i.filename)
                if not ok:
                    res.ok = False
                    res.errors.append(f"unsafe member path rejected: {why}")
                    return res
            budget.preflight(sum(i.file_size for i in infos), [i.file_size for i in infos], ident.size)
            for i in infos:
                dest = _safe_dest(out_dir, i.filename)
                if dest is None:
                    res.warnings.append(f"skipped unsafe member {i.filename!r}")
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                try:
                    with zf.open(i) as fh:
                        n = _bounded_copy(fh, dest, cap)
                except (zipfile.BadZipFile, OSError, EOFError) as e:
                    res.partial = True
                    res.errors.append(f"{i.filename}: {e}")
                    continue
                budget.account(n)
                res.members.append(ExtractedMember(dest, i.filename))
        return res

    def _tar(self, src, ident, out_dir, budget) -> ExtractResult:
        res = ExtractResult(method="stdlib-tar")
        cap = get_config().limits.max_extracted_file_bytes
        with tarfile.open(src) as tf:
            members = tf.getmembers()
            regs = [m for m in members if m.isreg()]
            skipped_links = [m.name for m in members if m.issym() or m.islnk() or m.isdev()]
            for m in skipped_links[:20]:
                res.warnings.append(f"skipped link/device member {m!r}")
            for m in regs:
                ok, why = member_path_is_safe(m.name)
                if not ok:
                    res.ok = False
                    res.errors.append(f"unsafe member path rejected: {why}")
                    return res
            budget.preflight(sum(m.size for m in regs), [m.size for m in regs], ident.size)
            for m in regs:
                dest = _safe_dest(out_dir, m.name)
                if dest is None:
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                fh = tf.extractfile(m)
                if fh is None:
                    continue
                n = _bounded_copy(fh, dest, cap)
                budget.account(n)
                res.members.append(ExtractedMember(dest, m.name))
        return res

    def _stream(self, src, ident, out_dir, budget) -> ExtractResult:
        opener = {FileKind.GZIP: gzip.open, FileKind.BZIP2: bz2.open, FileKind.XZ: lzma.open}[ident.kind]
        res = ExtractResult(method=f"stdlib-{ident.kind.value}")
        cap = get_config().limits.max_extracted_file_bytes
        stem = Path(src.name).stem or "payload"
        if stem == src.name:
            stem += ".out"
        dest = out_dir / stem
        with opener(src, "rb") as fh:
            n = _bounded_copy(fh, dest, cap)
        budget.account(n)
        if ident.size and n / ident.size > get_config().limits.max_expansion_ratio and n > 64 * 1024 * 1024:
            dest.unlink(missing_ok=True)
            raise LimitExceeded("max_expansion_ratio", f"{ident.kind.value} stream expanded {n / ident.size:.0f}x", "container")
        res.members.append(ExtractedMember(dest, stem))
        return res
