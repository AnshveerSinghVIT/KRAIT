"""Recursive discovery: identify -> hash -> dedupe -> classify -> extract -> repeat.

Breadth-first over a bounded queue. Each artifact records its parent, depth,
extraction method and member path, so any driver can be traced back to the
original input. Identical content found again is recorded as a new location
(``duplicate_of``) but is not re-extracted or re-analyzed.
"""
from __future__ import annotations

import hashlib
import os
import time
from collections import deque
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional

from ..config import Config, get_config
from ..extraction import ExtractionBudget, LimitExceeded, default_extractors
from ..identification import FileKind, identify
from ..storage import Store
from .classify import classify

HASH_CHUNK = 1024 * 1024


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(HASH_CHUNK)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


@dataclass
class DiscoveryStats:
    discovered: int = 0
    unique: int = 0
    duplicates: int = 0
    drivers: int = 0
    pe_other: int = 0
    containers: int = 0
    carved: int = 0
    extension_mismatches: int = 0
    extraction_errors: int = 0
    encrypted: int = 0
    bytes_extracted: int = 0
    max_depth: int = 0
    limit_hit: Optional[str] = None          # first limit hit (any scope)
    limits_hit: list = field(default_factory=list)
    job_limit_hit: Optional[str] = None      # a job-wide budget stopped discovery
    cancelled: bool = False
    duration_s: float = 0.0
    by_kind: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class _Item:
    path: Path
    name: str
    parent_id: Optional[str]
    depth: int
    method: str
    member_path: Optional[str] = None
    source_offset: Optional[int] = None
    from_carve: bool = False


class DiscoveryEngine:
    def __init__(self, store: Store, job_id: str, cfg: Optional[Config] = None,
                 extractors: Optional[list] = None):
        self.store = store
        self.job_id = job_id
        self.cfg = cfg or get_config()
        self.extractors = extractors if extractors is not None else default_extractors()
        self.job_dir = Path(self.cfg.work_dir) / "jobs" / job_id
        self.extract_root = self.job_dir / "x"
        self.stats = DiscoveryStats()
        self._seen: dict[str, str] = {}      # sha256 -> first artifact id in this job
        self._cancel = False

    def cancel(self) -> None:
        self._cancel = True

    def _event(self, message: str, level: str = "info", data=None) -> None:
        self.store.event(self.job_id, "discovery", message, level, data)

    # ------------------------------------------------------------------
    def run(self, input_path: Path | str) -> DiscoveryStats:
        t0 = time.monotonic()
        root = Path(input_path)
        if not root.exists():
            raise FileNotFoundError(root)
        queue: deque[_Item] = deque()
        if root.is_dir():
            dir_id = self.store.add_artifact(
                job_id=self.job_id, parent_id=None, sha256=None, name=root.name or str(root),
                member_path=None, stored_path=str(root), kind="directory",
                description="input directory", method="input", depth=0, size=0,
                relevance="container", reason="input directory", status="extracted")
            input_bytes = 0
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                dirnames.sort()
                for fn in sorted(filenames):
                    p = Path(dirpath) / fn
                    if p.is_symlink():
                        self._event(f"skipped symlink in input: {p}", "warning")
                        continue
                    input_bytes += p.stat().st_size
                    queue.append(_Item(p, fn, dir_id, 0, "input-dir", p.relative_to(root).as_posix()))
        else:
            input_bytes = root.stat().st_size
            queue.append(_Item(root, root.name, None, 0, "input"))

        budget = ExtractionBudget(self.cfg.limits, input_bytes)
        self._event(f"discovery started on {root.name}", data={"input_bytes": input_bytes})
        try:
            while queue:
                if self._cancel:
                    self.stats.cancelled = True
                    self._event("discovery cancelled", "warning")
                    break
                budget.check_time()
                self._process(queue.popleft(), queue, budget)
        except LimitExceeded as e:
            self.stats.limit_hit = self.stats.limit_hit or e.limit
            self.stats.limits_hit = sorted(set(self.stats.limits_hit) | {e.limit})
            self.stats.job_limit_hit = e.limit
            self._event(f"safety limit reached, stopping extraction: {e}", "warning",
                        {"limit": e.limit, "remaining_queue": len(queue)})
            # Items still queued were extracted but never examined; record them
            # so the manifest is honest about what was not processed.
            for it in queue:
                self.store.add_artifact(
                    job_id=self.job_id, parent_id=it.parent_id, sha256=None, name=it.name,
                    member_path=it.member_path, stored_path=str(it.path), kind="unknown",
                    method=it.method, depth=it.depth, size=0, relevance="skipped",
                    reason=f"not examined: {e.limit} reached", status="skipped_limit")
        self.stats.bytes_extracted = budget.total_bytes
        self.stats.duration_s = round(time.monotonic() - t0, 3)
        self._event("discovery finished", data=self.stats.as_dict())
        return self.stats

    # ------------------------------------------------------------------
    def _process(self, it: _Item, queue: deque, budget: ExtractionBudget) -> None:
        st = self.stats
        st.max_depth = max(st.max_depth, it.depth)
        try:
            ident = identify(it.path)
            sha = sha256_file(it.path)
        except OSError as e:
            st.extraction_errors += 1
            self.store.add_artifact(
                job_id=self.job_id, parent_id=it.parent_id, sha256=None, name=it.name,
                member_path=it.member_path, stored_path=str(it.path), kind="unknown",
                method=it.method, depth=it.depth, size=0, relevance="skipped",
                reason="unreadable", status="error", error=str(e))
            self._event(f"cannot read {it.name}: {e}", "error")
            return

        st.discovered += 1
        st.by_kind[ident.kind.value] = st.by_kind.get(ident.kind.value, 0) + 1
        if ident.extension_mismatch:
            st.extension_mismatches += 1
        rel = classify(it.path, ident, it.from_carve)
        first = self._seen.get(sha)
        self.store.upsert_blob(sha, ident.size, ident.kind.value, ident.description,
                               rel.label in ("driver", "efi_driver"),
                               ident.pe.machine if ident.pe and ident.pe.valid else None)
        common = dict(
            job_id=self.job_id, parent_id=it.parent_id, sha256=sha, name=it.name,
            member_path=it.member_path, stored_path=str(it.path), kind=ident.kind.value,
            description=ident.description, method=it.method, depth=it.depth, size=ident.size,
            source_offset=it.source_offset, extension_mismatch=ident.extension_mismatch,
            relevance=rel.label,
        )
        if first is not None:
            st.duplicates += 1
            self.store.add_artifact(**common, reason=f"duplicate content; {rel.reason}",
                                    duplicate_of=first, status="duplicate")
            return

        st.unique += 1
        if rel.label in ("driver", "efi_driver"):
            st.drivers += 1
        elif rel.label == "pe":
            st.pe_other += 1
        elif rel.label == "container":
            st.containers += 1
        if it.from_carve:
            st.carved += 1
        reason = rel.reason + ("; " + "; ".join(ident.notes) if ident.notes else "")
        aid = self.store.add_artifact(**common, reason=reason, status="discovered")
        self._seen[sha] = aid
        self._extract_children(aid, it, ident, queue, budget)

    def _container_limit(self, aid: str, it: _Item, e: LimitExceeded) -> None:
        """A per-container limit: skip this container, keep the job going."""
        self.stats.limit_hit = self.stats.limit_hit or e.limit
        self.stats.limits_hit = sorted(set(self.stats.limits_hit) | {e.limit})
        self.store.update_artifact(aid, status="skipped_limit", error=str(e))
        self._event(f"{it.name}: not extracted, {e}", "warning", {"limit": e.limit})

    def _extract_children(self, aid: str, it: _Item, ident, queue: deque,
                          budget: ExtractionBudget) -> None:
        handlers = [x for x in self.extractors if x.can_handle(it.path, ident)]
        if not handlers:
            return
        try:
            budget.check_depth(it.depth + 1)
        except LimitExceeded as e:
            self._container_limit(aid, it, e)
            return
        container_done = False
        errors: list[str] = []
        for ex in handlers:
            # Once a real container extractor succeeded, the stdlib fallback is
            # redundant; the carver still runs on PE/unknown hosts.
            if container_done and ex.name != "carve-pe":
                continue
            out_dir = self.extract_root / aid / ex.name
            try:
                res = ex.extract(it.path, ident, out_dir, budget)
            except LimitExceeded as e:
                if e.scope != "container":
                    raise
                self._container_limit(aid, it, e)
                return
            except Exception as e:  # one broken container must not abort the job
                errors.append(f"{ex.name}: {type(e).__name__}: {e}")
                continue
            if res.encrypted:
                self.stats.encrypted += 1
            if res.errors:
                errors += [f"{ex.name}: {m}" for m in res.errors]
            for w in res.warnings:
                self._event(f"{it.name}: {w}", "warning")
            if res.ok and res.members and ex.name != "carve-pe":
                container_done = True
            for m in res.members:
                queue.append(_Item(m.path, Path(m.member_path).name or m.path.name, aid,
                                   it.depth + 1, res.method, m.member_path, m.source_offset,
                                   from_carve=(ex.name == "carve-pe")))
            if res.members:
                self._event(f"{it.name}: {res.method} produced {len(res.members)} member(s)",
                            data={"duration_s": round(res.duration_s, 3)})
        if errors:
            self.stats.extraction_errors += 1
            status = "extracted_partial" if container_done else "extract_failed"
            self.store.update_artifact(aid, status=status, error="; ".join(errors)[:4000])
            self._event(f"{it.name}: extraction problems: {errors[0]}", "error")
        elif container_done:
            self.store.update_artifact(aid, status="extracted")
