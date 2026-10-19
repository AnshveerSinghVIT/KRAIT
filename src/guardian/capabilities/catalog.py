"""Capability catalog loader.

The catalog itself lives in ``data/capabilities.json`` so an analyst can review
and extend it without touching engine code. Each entry maps a kernel API to a
capability category. An imported API is an *observed capability*, never a
vulnerability on its own: the finding engine requires a reachable path and
absent access control before it escalates anything.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Optional

DATA_FILE = Path(__file__).resolve().parent / "data" / "capabilities.json"


@dataclass(frozen=True)
class Category:
    key: str
    title: str
    description: str
    weight: int
    apis: frozenset
    # Why this matters defensively, shown in reports.
    rationale: str = ""


@dataclass(frozen=True)
class Catalog:
    version: str
    categories: dict
    protections: dict          # protection signal -> APIs that provide it
    caller_context: frozenset  # APIs indicating user-controlled input

    def __post_init__(self) -> None:
        # Frozen dataclass: build the API -> category index once at load time.
        idx = {}
        for cat in self.categories.values():
            for api in cat.apis:
                idx.setdefault(api.lower(), cat)
        object.__setattr__(self, "_index", idx)

    def category_for(self, api: str) -> Optional[Category]:
        return self._index.get(api.lower())

    def protections_for(self, api: str) -> list[str]:
        out = []
        for name, apis in self.protections.items():
            if api.lower() in apis:
                out.append(name)
        return out


@lru_cache(maxsize=1)
def load_catalog(path: Optional[Path] = None) -> Catalog:
    raw = json.loads((path or DATA_FILE).read_text(encoding="utf-8"))
    cats = {}
    for key, c in raw["categories"].items():
        cats[key] = Category(
            key=key,
            title=c["title"],
            description=c["description"],
            weight=int(c["weight"]),
            apis=frozenset(a.lower() for a in c["apis"]),
            rationale=c.get("rationale", ""),
        )
    protections = {k: frozenset(a.lower() for a in v) for k, v in raw.get("protections", {}).items()}
    return Catalog(
        version=raw["version"],
        categories=cats,
        protections=protections,
        caller_context=frozenset(a.lower() for a in raw.get("caller_context", [])),
    )
