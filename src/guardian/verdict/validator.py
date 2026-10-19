"""Validate and normalise a raw LLM verdict against the evidence bundle.

This is the guardrail that makes an LLM verdict trustworthy: the model may
only cite evidence IDs that the engine actually produced, its verdict value
must be one of the allowed values, and a "vulnerable" verdict must be backed
by at least one citation. Anything else is rejected, and the caller falls back
to the deterministic verdict.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Optional

from .prompt import VERDICT_VALUES


@dataclass
class ValidatedVerdict:
    valid: bool
    verdict: Optional[str] = None
    confidence: Optional[float] = None
    rationale: Optional[str] = None
    cited_evidence_ids: list = field(default_factory=list)
    per_finding: list = field(default_factory=list)
    errors: list = field(default_factory=list)


def _extract_json(text: str) -> Optional[dict]:
    """Pull the first JSON object out of the model's reply.

    Models sometimes wrap JSON in prose or code fences despite instructions, so
    try a direct parse first, then the outermost brace-balanced substring.
    """
    text = text.strip()
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except Exception:
        pass
    fenced = re.sub(r"^```(?:json)?|```$", "", text, flags=re.MULTILINE).strip()
    try:
        obj = json.loads(fenced)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass
    start = text.find("{")
    if start < 0:
        return None
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                try:
                    obj = json.loads(text[start:i + 1])
                    return obj if isinstance(obj, dict) else None
                except Exception:
                    return None
    return None


def validate(raw_text: str, allowed_ids: set, allowed_categories: Optional[set] = None
             ) -> ValidatedVerdict:
    obj = _extract_json(raw_text or "")
    if obj is None:
        return ValidatedVerdict(valid=False, errors=["response was not valid JSON"])

    errors: list[str] = []
    verdict = obj.get("verdict")
    if verdict not in VERDICT_VALUES:
        errors.append(f"verdict must be one of {VERDICT_VALUES}, got {verdict!r}")

    confidence = obj.get("confidence")
    try:
        confidence = float(confidence)
        if not 0.0 <= confidence <= 1.0:
            errors.append("confidence out of range [0,1]")
            confidence = max(0.0, min(1.0, confidence))
    except (TypeError, ValueError):
        errors.append("confidence missing or not a number")
        confidence = None

    cited = obj.get("cited_evidence_ids") or []
    if not isinstance(cited, list):
        errors.append("cited_evidence_ids must be a list")
        cited = []
    invented = [c for c in cited if c not in allowed_ids]
    if invented:
        errors.append(f"cited evidence IDs not present in bundle: {invented}")

    if verdict == "vulnerable":
        valid_citations = [c for c in cited if c in allowed_ids]
        if not valid_citations:
            errors.append("a 'vulnerable' verdict must cite at least one real evidence ID")

    per_finding = obj.get("per_finding") or []
    if not isinstance(per_finding, list):
        per_finding = []
    if allowed_categories is not None:
        per_finding = [p for p in per_finding if isinstance(p, dict)
                       and p.get("category") in allowed_categories]

    rationale = obj.get("rationale")
    if not isinstance(rationale, str) or not rationale.strip():
        errors.append("rationale missing")
        rationale = None

    return ValidatedVerdict(
        valid=not errors,
        verdict=verdict if verdict in VERDICT_VALUES else None,
        confidence=confidence,
        rationale=rationale,
        cited_evidence_ids=[c for c in cited if c in allowed_ids],
        per_finding=per_finding,
        errors=errors,
    )
