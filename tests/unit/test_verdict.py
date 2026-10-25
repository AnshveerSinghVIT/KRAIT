"""Final-verdict layer: deterministic fallback, citation validation, LLM path."""
from __future__ import annotations

import json

from guardian.config import Config, LLMConfig
from guardian.verdict import (
    Provider,
    ProviderError,
    build_bundle,
    build_provider,
    decide,
    deterministic_verdict,
    evidence_ids,
    validate,
)


def _assessment(**over) -> dict:
    base = {
        "sha256": "a" * 64,
        "is_driver": True,
        "exposes_interface": True,
        "device_names": [r"\Device\Foo"],
        "protections": [],
        "risk_score": 60,
        "risk_band": "high",
        "findings": [{
            "category": "physical_memory", "title": "Physical memory", "tier": "exposed",
            "severity": "high", "score": 24.0, "rationale": "r",
            "evidence": [{"id": "imp-abc123", "kind": "import",
                          "detail": "imports MmMapIoSpace", "location": "IAT:0x1000"}],
            "reachable_paths": [],
        }],
    }
    base.update(over)
    return base


class FakeProvider(Provider):
    name = "fake"
    model = "test"

    def __init__(self, reply):
        self._reply = reply

    def complete(self, system, user):
        if isinstance(self._reply, Exception):
            raise self._reply
        return self._reply


# ---- deterministic -----------------------------------------------------

def test_deterministic_not_a_driver():
    v = deterministic_verdict(_assessment(is_driver=False, findings=[]))
    assert v.verdict == "not_vulnerable" and v.source == "deterministic"


def test_deterministic_exposed_only_is_inconclusive():
    v = deterministic_verdict(_assessment())
    assert v.verdict == "inconclusive"  # imports can't prove the path is unprotected


def _with_path(category="physical_memory", checks=(), **traits):
    a = _assessment()
    a["findings"][0]["category"] = category
    a["findings"][0]["tier"] = "unprotected" if not checks else "reachable"
    a["findings"][0]["reachable_paths"] = [{
        "api": "MmMapIoSpace", "function": "Dispatch", "call_site": "0x1",
        "from_dispatch": True, "checks": list(checks)}]
    a["traits"] = {"functions": 40, "slot_count": 3, "pnp_bound": False,
                   "dispatch_kind": "irp", "device_acl": False, **traits}
    return a


def test_small_legacy_driver_with_unguarded_primitive_is_vulnerable():
    assert deterministic_verdict(_with_path()).verdict == "vulnerable"


def test_pnp_hardware_driver_is_not_flagged_for_port_or_mmio_access():
    v = deterministic_verdict(_with_path(pnp_bound=True))
    assert v.verdict != "vulnerable"


def test_large_subsystem_driver_is_not_flagged_for_kernel_primitive():
    v = deterministic_verdict(_with_path("process_control", functions=1500))
    assert v.verdict == "inconclusive" and "Review" in v.rationale


def test_privilege_check_on_path_clears_the_primitive():
    v = deterministic_verdict(_with_path(checks=("privilege_check",)))
    assert v.verdict == "not_vulnerable"


def test_probing_alone_is_not_authorisation():
    assert deterministic_verdict(_with_path(checks=("input_probing",))).verdict == "vulnerable"


def test_unresolved_dispatch_stays_inconclusive():
    a = _assessment()
    a["traits"] = {"dispatch_kind": "none"}
    assert deterministic_verdict(a).verdict == "inconclusive"


def test_deterministic_known_vulnerable_is_vulnerable():
    a = _assessment()
    a["findings"][0]["tier"] = "known_vulnerable"
    v = deterministic_verdict(a)
    assert v.verdict == "vulnerable" and v.confidence >= 0.9


# ---- validator ---------------------------------------------------------

def test_validator_rejects_invented_citation():
    allowed = {"imp-abc123"}
    res = validate(json.dumps({
        "verdict": "vulnerable", "confidence": 0.9, "rationale": "x",
        "cited_evidence_ids": ["imp-abc123", "ghi-deadbeef"], "per_finding": [],
    }), allowed)
    assert not res.valid
    assert any("not present" in e for e in res.errors)


def test_validator_requires_citation_for_vulnerable():
    res = validate(json.dumps({
        "verdict": "vulnerable", "confidence": 0.9, "rationale": "x",
        "cited_evidence_ids": [], "per_finding": [],
    }), {"imp-abc123"})
    assert not res.valid and any("at least one" in e for e in res.errors)


def test_validator_accepts_grounded_verdict_and_strips_unknown_category():
    res = validate(json.dumps({
        "verdict": "vulnerable", "confidence": 0.8, "rationale": "grounded",
        "cited_evidence_ids": ["imp-abc123"],
        "per_finding": [{"category": "physical_memory", "assessment": "ok"},
                        {"category": "nope", "assessment": "drop me"}],
    }), {"imp-abc123"}, {"physical_memory"})
    assert res.valid and res.cited_evidence_ids == ["imp-abc123"]
    assert [p["category"] for p in res.per_finding] == ["physical_memory"]


def test_validator_handles_non_json_and_fenced():
    assert not validate("not json at all", set()).valid
    fenced = "```json\n" + json.dumps({
        "verdict": "inconclusive", "confidence": 0.5, "rationale": "r",
        "cited_evidence_ids": [], "per_finding": []}) + "\n```"
    assert validate(fenced, set()).valid


# ---- decide orchestration ---------------------------------------------

def test_decide_without_provider_is_deterministic():
    v = decide(_assessment(), Config(llm=LLMConfig(enabled=False)), provider=None)
    assert v.source == "deterministic"


def test_decide_uses_valid_llm_verdict_and_keeps_deterministic(monkeypatch):
    monkeypatch.setenv("GUARDIAN_LLM_SCOPE", "all")
    reply = json.dumps({
        "verdict": "vulnerable", "confidence": 0.88, "rationale": "reachable & unchecked",
        "cited_evidence_ids": ["imp-abc123"],
        "per_finding": [{"category": "physical_memory", "assessment": "exposed"}],
    })
    a = _assessment()
    a["findings"][0]["reachable_paths"] = [
        {"api": "MmMapIoSpace", "function": "Dispatch", "call_site": "0x1", "from_dispatch": True, "checks": []}]
    v = decide(a, Config(), provider=FakeProvider(reply))
    assert v.source == "llm" and v.verdict == "vulnerable"
    assert v.model == "fake:test" and v.deterministic["source"] == "deterministic"


def test_decide_falls_back_when_llm_hallucinates_citation():
    reply = json.dumps({
        "verdict": "vulnerable", "confidence": 0.9, "rationale": "x",
        "cited_evidence_ids": ["imp-does-not-exist"], "per_finding": []})
    v = decide(_assessment(), Config(), provider=FakeProvider(reply))
    assert v.source == "deterministic" and "rejected" in v.fallback_reason


def test_decide_falls_back_on_provider_error():
    v = decide(_assessment(), Config(), provider=FakeProvider(ProviderError("boom")))
    assert v.source == "deterministic" and "unavailable" in v.fallback_reason


# ---- bundle / provider selection --------------------------------------

def test_bundle_exposes_only_structured_evidence():
    b = build_bundle(_assessment())
    assert set(b) >= {"sha256", "is_driver", "findings", "deterministic_risk_band"}
    assert b["findings"][0]["evidence"][0]["id"] == "imp-abc123"
    assert evidence_ids(_assessment()) == {"imp-abc123"}


def test_build_provider_gemini_needs_key(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    cfg = Config(llm=LLMConfig(enabled=True, provider="gemini"))
    assert build_provider(cfg) is None
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    cfg = Config(llm=LLMConfig(enabled=True, provider="gemini"))
    provider = build_provider(cfg)
    assert provider is not None and provider.name == "gemini"


class _Resp:
    def __init__(self, status, body):
        self.status_code, self._body, self.text = status, body, json.dumps(body)

    def json(self):
        return self._body


def test_gemini_skips_thought_parts_and_reports_errors(monkeypatch):
    import httpx
    import pytest
    from guardian.verdict import GeminiProvider

    ok = {"candidates": [{"content": {"parts": [
        {"text": "thinking...", "thought": True}, {"text": '{"verdict": "inconclusive"}'}]}}]}
    monkeypatch.setattr(httpx, "post", lambda *a, **k: _Resp(200, ok))
    assert GeminiProvider("k-secret").complete("s", "u") == '{"verdict": "inconclusive"}'

    err = {"error": {"message": "model retired; key=k-secret"}}
    monkeypatch.setattr(httpx, "post", lambda *a, **k: _Resp(404, err))
    with pytest.raises(ProviderError) as e:
        GeminiProvider("k-secret").complete("s", "u")
    assert "404" in str(e.value) and "model retired" in str(e.value)
    assert "k-secret" not in str(e.value)


def test_gemini_model_env_override(monkeypatch):
    monkeypatch.setenv("GUARDIAN_GEMINI_MODEL", "gemini-custom")
    assert LLMConfig().gemini_model == "gemini-custom"


def test_build_provider_off_when_disabled():
    assert build_provider(Config(llm=LLMConfig(enabled=False))) is None


def test_llm_only_arbitrates_inconclusive_by_default(monkeypatch):
    monkeypatch.delenv("GUARDIAN_LLM_SCOPE", raising=False)
    a = _with_path()  # deterministic: vulnerable
    reply = json.dumps({"verdict": "not_vulnerable", "confidence": 0.9, "rationale": "x",
                        "cited_evidence_ids": [], "per_finding": []})
    v = decide(a, Config(), provider=FakeProvider(reply))
    assert v.source == "deterministic" and v.verdict == "vulnerable"
