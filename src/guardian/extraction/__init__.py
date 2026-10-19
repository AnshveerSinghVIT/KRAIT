"""Extraction plugins. Order matters: container extractors run first, then
the PE carver recovers payloads that are not ordinary archive members."""
from .base import ExtractedMember, ExtractResult, Extractor
from .safety import ExtractionBudget, LimitExceeded
from .sevenzip import SevenZipExtractor
from .stdlib import StdlibExtractor
from .carve import PECarver, find_embedded_pes


def default_extractors() -> list:
    return [SevenZipExtractor(), StdlibExtractor(), PECarver()]


__all__ = ["ExtractedMember", "ExtractResult", "Extractor", "ExtractionBudget", "LimitExceeded",
           "SevenZipExtractor", "StdlibExtractor", "PECarver", "find_embedded_pes", "default_extractors"]
