"""YARA scanning for known-vulnerable-driver indicators.

This module is a *detection* layer for defensive triage. It compiles analyst
rules from the rules directory and reports which, if any, match a binary. A
match raises a finding to the ``known_vulnerable`` tier in the capability
engine, so rules here are deliberately conservative: they should assert
"this is a known-bad / known-vulnerable driver", not merely "this driver has
a capability" (capabilities are already handled statically).

Rules are loaded from two namespaces:

  rules/accepted/    reviewed rules that may set ``known_vulnerable``
  rules/candidates/  machine- or draft-generated rules, informational only

``yara-python`` is an optional import: if it is missing or no rules compile,
scanning degrades to a no-op with a recorded reason rather than failing a scan.
"""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional

YARA_SCAN_VERSION = "1"

# A match in this namespace is authoritative enough to set known_vulnerable.
ACCEPTED_NS = "accepted"
CANDIDATE_NS = "candidates"


@dataclass
class YaraMatch:
    rule: str
    namespace: str
    tags: list = field(default_factory=list)
    meta: dict = field(default_factory=dict)
    # Offsets of matched strings, bounded, for the report / evidence trail.
    locations: list = field(default_factory=list)

    @property
    def authoritative(self) -> bool:
        """Whether this match may escalate a finding to known_vulnerable."""
        return self.namespace == ACCEPTED_NS

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class YaraResult:
    ok: bool = True
    available: bool = False          # yara-python present AND rules compiled
    reason: Optional[str] = None     # why unavailable, if so
    rules_dir: Optional[str] = None
    rule_count: int = 0
    matches: list = field(default_factory=list)
    duration_s: float = 0.0

    @property
    def authoritative_rules(self) -> list:
        return [m.rule for m in self.matches if isinstance(m, YaraMatch) and m.authoritative]

    @property
    def known_vulnerable(self) -> bool:
        return bool(self.authoritative_rules)

    def match_names(self) -> list:
        return [m.rule if isinstance(m, YaraMatch) else m.get("rule") for m in self.matches]

    def as_dict(self) -> dict:
        d = asdict(self)
        d["matches"] = [m.as_dict() if isinstance(m, YaraMatch) else m for m in self.matches]
        d["known_vulnerable"] = self.known_vulnerable
        d["authoritative_rules"] = self.authoritative_rules
        return d


def _import_yara():
    try:
        import yara  # type: ignore
        return yara, None
    except Exception as e:  # pragma: no cover - exercised only without yara
        return None, f"yara-python unavailable: {type(e).__name__}: {e}"


def _namespace_sources(rules_dir: Path, namespace: str) -> dict:
    """Map a filepath string -> namespace for every ``.yar``/``.yara`` file."""
    sub = rules_dir / namespace
    sources: dict[str, str] = {}
    if not sub.exists():
        return sources
    for pattern in ("*.yar", "*.yara"):
        for path in sorted(sub.glob(pattern)):
            sources[str(path)] = namespace
    return sources


class YaraScanner:
    """Compiles rules once and scans many files.

    Compilation is lazy and cached. A compile failure is retained as ``reason``
    so callers can report *why* YARA was skipped instead of silently ignoring
    it. The scanner never raises on a bad rule file or an unreadable target.
    """

    def __init__(self, rules_dir: Path | str, timeout_s: int = 60,
                 max_locations: int = 32):
        self.rules_dir = Path(rules_dir)
        self.timeout_s = timeout_s
        self.max_locations = max_locations
        self._compiled = None
        self._reason: Optional[str] = None
        self._rule_count = 0
        self._loaded = False

    def _filepaths(self) -> dict:
        sources: dict[str, str] = {}
        sources.update(_namespace_sources(self.rules_dir, ACCEPTED_NS))
        sources.update(_namespace_sources(self.rules_dir, CANDIDATE_NS))
        return sources

    def load(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        yara, reason = _import_yara()
        if yara is None:
            self._reason = reason
            return
        filepaths = self._filepaths()
        if not filepaths:
            self._reason = f"no rule files found under {self.rules_dir}"
            return
        try:
            # yara-python uses each filepaths key as that file's YARA namespace.
            # Keys are "<namespace>:<index>" so identically named rules in two
            # files cannot collide, and the authority prefix is recoverable.
            keys = {f"{ns}:{i}": path for i, (path, ns) in enumerate(filepaths.items())}
            compiled = yara.compile(filepaths=keys)
            self._compiled = compiled
            self._namespaces = {k: k.split(":", 1)[0] for k in keys}
            self._rule_count = sum(1 for _ in compiled)
        except Exception as e:
            self._reason = f"rule compilation failed: {type(e).__name__}: {e}"
            self._compiled = None

    @property
    def available(self) -> bool:
        self.load()
        return self._compiled is not None

    @property
    def reason(self) -> Optional[str]:
        """Why scanning is unavailable, or None when rules compiled."""
        self.load()
        return self._reason

    def fingerprint(self) -> str:
        """Short hash of every rule file's path and content.

        Used in the analysis cache key so editing, adding or moving a rule
        between namespaces invalidates results computed with the old set.
        """
        h = hashlib.sha256()
        for path, ns in sorted(self._filepaths().items()):
            h.update(f"{ns}\0{Path(path).name}\0".encode())
            try:
                h.update(Path(path).read_bytes())
            except OSError:
                h.update(b"<unreadable>")
        return h.hexdigest()[:12]

    def scan_file(self, path: Path | str) -> YaraResult:
        self.load()
        res = YaraResult(rules_dir=str(self.rules_dir), rule_count=self._rule_count)
        if self._compiled is None:
            res.available = False
            res.reason = self._reason
            return res
        res.available = True
        t0 = time.monotonic()
        try:
            raw = self._compiled.match(str(path), timeout=self.timeout_s)
        except Exception as e:
            res.ok = False
            res.reason = f"match failed: {type(e).__name__}: {e}"
            res.duration_s = round(time.monotonic() - t0, 3)
            return res
        for m in raw:
            namespace = self._resolve_namespace(m)
            locations = []
            for s in getattr(m, "strings", []) or []:
                for inst in getattr(s, "instances", []) or []:
                    locations.append(getattr(inst, "offset", None))
                    if len(locations) >= self.max_locations:
                        break
                if len(locations) >= self.max_locations:
                    break
            res.matches.append(YaraMatch(
                rule=m.rule,
                namespace=namespace,
                tags=list(getattr(m, "tags", []) or []),
                meta=dict(getattr(m, "meta", {}) or {}),
                locations=[loc for loc in locations if loc is not None],
            ))
        res.duration_s = round(time.monotonic() - t0, 3)
        return res

    def _resolve_namespace(self, match) -> str:
        ns_key = getattr(match, "namespace", "") or ""
        # Our keys are "<namespace>:<index>"; recover the namespace prefix.
        if ":" in ns_key:
            prefix = ns_key.split(":", 1)[0]
            if prefix in (ACCEPTED_NS, CANDIDATE_NS):
                return prefix
        return getattr(self, "_namespaces", {}).get(ns_key, CANDIDATE_NS)


def scan(path: Path | str, rules_dir: Path | str, timeout_s: int = 60) -> YaraResult:
    """Convenience one-shot scan (recompiles each call; prefer YaraScanner)."""
    return YaraScanner(rules_dir, timeout_s=timeout_s).scan_file(path)
