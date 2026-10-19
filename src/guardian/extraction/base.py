"""Extractor plugin interface."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Protocol

from ..identification import Identification
from .safety import ExtractionBudget


@dataclass
class ExtractedMember:
    path: Path                      # where the member now lives on disk
    member_path: str                # path inside the container (or carve label)
    source_offset: Optional[int] = None  # byte offset for carved payloads


@dataclass
class ExtractResult:
    method: str
    members: list[ExtractedMember] = field(default_factory=list)
    ok: bool = True
    encrypted: bool = False
    partial: bool = False
    unsupported: bool = False
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    duration_s: float = 0.0
    tool_exit_code: Optional[int] = None


class Extractor(Protocol):
    name: str

    def can_handle(self, src: Path, ident: Identification) -> bool: ...

    def extract(self, src: Path, ident: Identification, out_dir: Path,
                budget: ExtractionBudget) -> ExtractResult: ...
