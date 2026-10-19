"""Path-safety helpers and per-job extraction budget.

All extraction output is untrusted. Paths are resolved and checked against the
extraction root; links and reparse points are removed rather than followed.
"""
from __future__ import annotations

import os
import stat
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath

from ..config import SafetyLimits


class LimitExceeded(Exception):
    """A configured safety limit was hit; extraction stops gracefully."""

    def __init__(self, limit: str, detail: str, scope: str = "job"):
        super().__init__(f"{limit}: {detail}")
        self.limit = limit
        self.detail = detail
        # "container": only the offending container is skipped.
        # "job": a job-wide budget is exhausted; discovery stops.
        self.scope = scope


def member_path_is_safe(name: str) -> tuple[bool, str]:
    """Reject absolute paths, drive letters, UNC paths and '..' traversal."""
    if not name:
        return False, "empty member name"
    if "\x00" in name:
        return False, "NUL in member name"
    for pure in (PurePosixPath(name.replace("\\", "/")), PureWindowsPath(name)):
        if pure.is_absolute() or pure.anchor:
            return False, f"absolute path {name!r}"
        if any(part == ".." for part in pure.parts):
            return False, f"path traversal {name!r}"
    if len(name) >= 2 and name[1] == ":":
        return False, f"drive-qualified path {name!r}"
    return True, ""


def is_within(root: Path, candidate: Path) -> bool:
    try:
        root_r = root.resolve()
        cand_r = candidate.resolve()
    except OSError:
        return False
    return cand_r == root_r or root_r in cand_r.parents


def _is_link_or_reparse(p: Path) -> bool:
    try:
        st = os.lstat(p)
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & 0x400)  # FILE_ATTRIBUTE_REPARSE_POINT


def sanitize_tree(root: Path) -> tuple[list[Path], list[str]]:
    """Walk an extraction root without following links.

    Returns (regular files inside root, warnings). Links/reparse points and
    anything that resolves outside the root are deleted and reported.
    """
    files: list[Path] = []
    warnings: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        d = Path(dirpath)
        for name in list(dirnames):
            p = d / name
            if _is_link_or_reparse(p):
                warnings.append(f"removed directory link {p.relative_to(root)}")
                try:
                    os.unlink(p) if not p.is_dir() else os.rmdir(p)
                except OSError:
                    pass
                dirnames.remove(name)
        for name in filenames:
            p = d / name
            if _is_link_or_reparse(p):
                warnings.append(f"removed link {p.relative_to(root)}")
                try:
                    os.unlink(p)
                except OSError:
                    pass
                continue
            if not is_within(root, p):
                warnings.append(f"removed out-of-root file {p}")
                try:
                    os.unlink(p)
                except OSError:
                    pass
                continue
            files.append(p)
    return files, warnings


@dataclass
class ExtractionBudget:
    """Shared, thread-safe accounting of a job's extraction consumption."""
    limits: SafetyLimits
    input_bytes: int
    started: float = field(default_factory=time.monotonic)
    total_bytes: int = 0
    artifacts: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def check_time(self) -> None:
        elapsed = time.monotonic() - self.started
        if elapsed > self.limits.max_extraction_seconds:
            raise LimitExceeded("max_extraction_seconds", f"{elapsed:.0f}s elapsed")

    def check_depth(self, depth: int) -> None:
        if depth > self.limits.max_recursion_depth:
            raise LimitExceeded("max_recursion_depth", f"depth {depth}", "container")

    def preflight(self, declared_total: int, member_sizes: list[int], container_size: int) -> None:
        """Check declared archive contents before extracting anything."""
        biggest = max(member_sizes, default=0)
        if biggest > self.limits.max_extracted_file_bytes:
            raise LimitExceeded("max_extracted_file_bytes", f"member of {biggest} bytes", "container")
        if container_size > 0 and declared_total / container_size > self.limits.max_expansion_ratio \
                and declared_total > 64 * 1024 * 1024:
            raise LimitExceeded("max_expansion_ratio",
                                f"{declared_total} bytes from {container_size} ({declared_total / container_size:.0f}x)",
                                "container")
        with self._lock:
            if self.total_bytes + declared_total > self.limits.max_total_extracted_bytes:
                raise LimitExceeded("max_total_extracted_bytes",
                                    f"{self.total_bytes + declared_total} bytes")
            if self.artifacts + len(member_sizes) > self.limits.max_artifacts:
                raise LimitExceeded("max_artifacts", f"{self.artifacts + len(member_sizes)} artifacts")

    def account(self, nbytes: int, count: int = 1) -> None:
        with self._lock:
            self.total_bytes += nbytes
            self.artifacts += count
            if self.total_bytes > self.limits.max_total_extracted_bytes:
                raise LimitExceeded("max_total_extracted_bytes", f"{self.total_bytes} bytes")
            if self.artifacts > self.limits.max_artifacts:
                raise LimitExceeded("max_artifacts", f"{self.artifacts} artifacts")
            if self.input_bytes > 0 and self.total_bytes > 64 * 1024 * 1024 and \
                    self.total_bytes / self.input_bytes > self.limits.max_expansion_ratio:
                raise LimitExceeded("max_expansion_ratio",
                                    f"job expanded {self.total_bytes / self.input_bytes:.0f}x")
