"""7-Zip command-line extractor.

Flow per container: ``7z l -slt`` (listing) -> preflight checks (traversal,
sizes, expansion ratio, encryption) -> one ``7z x`` pass into an isolated
directory -> post-walk sanitisation. Commands are argument arrays; stdin is
closed and a dummy password is passed so encrypted archives fail fast instead
of prompting.
"""
from __future__ import annotations

import re
import subprocess
import time
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Optional

from ..config import get_config
from ..identification import FileKind, Identification
from .base import ExtractedMember, ExtractResult
from .safety import ExtractionBudget, LimitExceeded, member_path_is_safe, sanitize_tree

DUMMY_PASSWORD = "-pguardian-no-password"

# 7-Zip reports these as archive "Type" for plain executables; opening a normal
# PE as an archive just yields its sections, which is noise, not payload.
NON_PAYLOAD_TYPES = {"PE", "TE", "ELF", "MachO", "COFF", "Hfs", "Ext", "FAT"}

# For PE inputs we only accept genuine installer/SFX container types.
PE_PAYLOAD_TYPES = {"Nsis", "7z", "zip", "Rar", "Rar5", "Cab", "Compound", "Msi",
                    "gzip", "xz", "bzip2", "tar", "Iso", "Udf", "Wim", "Chm", "Arj", "lzma"}


@dataclass
class Listing:
    archive_type: Optional[str]
    entries: list[dict]
    encrypted: bool
    errors: list[str]
    exit_code: int


@lru_cache(maxsize=4)
def sevenzip_version(exe: str) -> str:
    try:
        out = subprocess.run([exe], capture_output=True, text=True, timeout=15,
                             stdin=subprocess.DEVNULL, errors="replace").stdout
    except Exception as e:  # pragma: no cover
        return f"unknown ({e})"
    m = re.search(r"7-Zip[^\n]*?(\d+\.\d+)", out)
    return m.group(1) if m else "unknown"


def _run(cmd: list[str], timeout: int, max_out: int) -> tuple[int, str, str, float]:
    t0 = time.monotonic()
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
        rc = p.returncode
        out, err = p.stdout[:max_out], p.stderr[:max_out]
    except subprocess.TimeoutExpired as e:
        return -9, (e.stdout or b"")[:max_out].decode("utf-8", "replace"), "timeout", time.monotonic() - t0
    return rc, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"), time.monotonic() - t0


def list_archive(exe: str, src: Path, timeout: int, max_out: int) -> Listing:
    rc, out, err, _ = _run([exe, "l", "-slt", DUMMY_PASSWORD, "--", str(src)], timeout, max_out)
    text = out + "\n" + err
    encrypted = bool(re.search(r"Wrong password|Can not open encrypted archive|Encrypted = \+", text))
    errors = [ln.strip() for ln in text.splitlines()
              if re.search(r"ERROR|Can not open|Headers Error|Unexpected end|Data Error", ln)]
    # Header section precedes the "----------" separator; entries follow.
    archive_type = None
    head, _, body = out.partition("----------")
    for m in re.finditer(r"^Type = (.+)$", head, re.M):
        archive_type = m.group(1).strip()
    entries: list[dict] = []
    for block in re.split(r"\r?\n\r?\n", body):
        item: dict = {}
        for ln in block.splitlines():
            k, sep, v = ln.partition(" = ")
            if sep:
                item[k.strip()] = v.strip()
        if "Path" in item:
            entries.append(item)
    return Listing(archive_type, entries, encrypted, errors, rc)


class SevenZipExtractor:
    name = "7z"

    def __init__(self, exe: Optional[str] = None):
        self.exe = exe or get_config().sevenzip

    @property
    def available(self) -> bool:
        return bool(self.exe) and Path(self.exe).exists()

    def can_handle(self, src: Path, ident: Identification) -> bool:
        if not self.available:
            return False
        if ident.is_container:
            return True
        if ident.kind == FileKind.PE and ident.pe is not None and not ident.driver_like:
            # Only probe executables that could be installers/SFX: those with an
            # overlay or substantial size. Kernel drivers are never probed.
            return ident.pe.has_overlay or ident.size > 1024 * 1024
        return False

    def extract(self, src: Path, ident: Identification, out_dir: Path,
                budget: ExtractionBudget) -> ExtractResult:
        cfg = get_config()
        lim = cfg.limits
        res = ExtractResult(method=f"7z {sevenzip_version(self.exe)}")
        t0 = time.monotonic()
        listing = list_archive(self.exe, src, lim.max_single_tool_seconds, lim.max_tool_output_bytes)
        if listing.archive_type:
            res.method += f" (type={listing.archive_type})"
        if ident.kind == FileKind.PE and (listing.archive_type is None or
                                          listing.archive_type not in PE_PAYLOAD_TYPES):
            res.ok = False
            res.unsupported = True
            res.duration_s = time.monotonic() - t0
            return res
        if listing.archive_type in NON_PAYLOAD_TYPES:
            res.ok = False
            res.unsupported = True
            res.duration_s = time.monotonic() - t0
            return res
        if listing.encrypted:
            res.ok = False
            res.encrypted = True
            res.errors.append("archive is encrypted (password required)")
            res.duration_s = time.monotonic() - t0
            return res
        files = [e for e in listing.entries if e.get("Folder") != "+" and not
                 e.get("Attributes", "").startswith("D")]
        if not files and listing.exit_code != 0:
            res.ok = False
            res.unsupported = True
            res.errors += listing.errors or [f"7z could not open (exit {listing.exit_code})"]
            res.duration_s = time.monotonic() - t0
            return res
        bad = []
        for e in files:
            ok, why = member_path_is_safe(e["Path"])
            if not ok:
                bad.append(why)
        if bad:
            # Reject the container entirely: a traversal attempt is hostile and
            # 7-Zip's own sanitisation must not be our only defence.
            res.ok = False
            res.errors += [f"unsafe member path rejected: {b}" for b in bad[:10]]
            res.duration_s = time.monotonic() - t0
            return res
        sizes = []
        for e in files:
            try:
                sizes.append(int(e.get("Size") or 0))
            except ValueError:
                sizes.append(0)
        budget.preflight(sum(sizes), sizes, ident.size)  # may raise LimitExceeded

        out_dir.mkdir(parents=True, exist_ok=True)
        rc, out, err, _ = _run([self.exe, "x", "-y", "-bd", "-bb0", DUMMY_PASSWORD,
                                f"-o{out_dir}", "--", str(src)],
                               lim.max_single_tool_seconds, lim.max_tool_output_bytes)
        res.tool_exit_code = rc
        if rc == -9:
            res.errors.append(f"7z extraction timed out after {lim.max_single_tool_seconds}s")
            res.partial = True
        elif rc not in (0, 1):
            msg = (err or out).strip().splitlines()[-3:]
            res.errors.append(f"7z exit {rc}: {' | '.join(msg)}")
            res.partial = True
        if re.search(r"Wrong password", out + err):
            res.encrypted = True
        extracted, warnings = sanitize_tree(out_dir)
        res.warnings += warnings
        for p in extracted:
            sz = p.stat().st_size
            if sz > lim.max_extracted_file_bytes:
                p.unlink(missing_ok=True)
                res.warnings.append(f"dropped oversized member {p.name} ({sz} bytes)")
                continue
            budget.account(sz)
            res.members.append(ExtractedMember(p, p.relative_to(out_dir).as_posix()))
        if res.errors and not res.members:
            res.ok = False
        res.duration_s = time.monotonic() - t0
        return res


__all__ = ["SevenZipExtractor", "LimitExceeded", "sevenzip_version", "list_archive"]
