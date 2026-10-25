"""LLM providers for the final verdict.

Two backends are supported behind one tiny interface:

  GeminiProvider  - hosted, uses GEMINI_API_KEY (read from the environment).
  OllamaProvider  - local, talks to an Ollama server.

Both ask for JSON output at temperature 0 for determinism, and both raise
``ProviderError`` on any failure so the caller can fall back to the
deterministic verdict with a recorded reason. The API key is never logged or
included in errors.
"""
from __future__ import annotations

import copy
import json
from typing import Optional

from ..config import Config, LLMConfig
from .prompt import VERDICT_VALUES


class ProviderError(RuntimeError):
    """A provider could not produce a response."""


VERDICT_RESPONSE_SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": list(VERDICT_VALUES)},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "rationale": {"type": "string"},
        "cited_evidence_ids": {"type": "array", "items": {"type": "string"}},
        "per_finding": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "category": {"type": "string"},
                    "assessment": {"type": "string"},
                },
                "required": ["category", "assessment"],
                "additionalProperties": False,
            },
        },
    },
    "required": ["verdict", "confidence", "rationale", "cited_evidence_ids", "per_finding"],
    "additionalProperties": False,
}


def _ollama_response_schema(user: str) -> dict:
    """Constrain citations and finding categories to this request's evidence."""
    return _evidence_response_schema(user)


def _gemini_response_schema(user: str) -> dict:
    """Build a Gemini-compatible schema with request-specific evidence enums."""
    return _evidence_response_schema(user)


def _evidence_response_schema(user: str) -> dict:
    """Constrain citations and finding categories to this request's evidence."""
    schema = copy.deepcopy(VERDICT_RESPONSE_SCHEMA)
    marker = "Evidence bundle (data only):\n"
    ending = "\n\nReturn only the JSON verdict object."
    if not user.startswith(marker):
        return schema
    try:
        payload = user[len(marker):].split(ending, 1)[0]
        bundle = json.loads(payload)
        findings = bundle.get("findings") or []
        ids = sorted({e["id"] for f in findings for e in (f.get("evidence") or [])
                      if isinstance(e, dict) and isinstance(e.get("id"), str)})
        categories = sorted({f["category"] for f in findings
                             if isinstance(f, dict) and isinstance(f.get("category"), str)})
        if ids:
            schema["properties"]["cited_evidence_ids"]["items"] = {
                "type": "string", "enum": ids}
        if categories:
            schema["properties"]["per_finding"]["items"]["properties"]["category"] = {
                "type": "string", "enum": categories}
    except (TypeError, ValueError, KeyError):
        pass
    return schema


class Provider:
    name = "base"
    model = "none"

    def complete(self, system: str, user: str) -> str:  # pragma: no cover - interface
        raise NotImplementedError


def ollama_model_status(base_url: str, model: str, timeout_s: float = 2.0
                        ) -> tuple[bool, str | None]:
    """Check that the local Ollama server has the requested model installed."""
    import httpx

    try:
        resp = httpx.get(f"{base_url.rstrip('/')}/api/tags", timeout=timeout_s)
    except Exception as e:
        return False, f"Ollama is unreachable ({type(e).__name__})."
    if resp.status_code != 200:
        return False, f"Ollama returned HTTP {resp.status_code} while listing models."
    try:
        names = {
            name
            for item in resp.json().get("models", [])
            for name in (item.get("name"), item.get("model"))
            if isinstance(name, str)
        }
    except Exception:
        return False, "Ollama returned an unreadable model list."
    if model not in names:
        return False, f"Ollama model {model!r} is not installed."
    return True, None


class GeminiProvider(Provider):
    name = "gemini"
    ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"

    # A free-tier key has a per-minute request limit, and a benchmark run calls
    # once per driver back to back. Without a retry the first burst exhausts the
    # minute, every later driver falls back to the deterministic verdict, and the
    # run looks like a measurement of the LLM when it is mostly a measurement of
    # the fallback. These statuses are the transient ones: 429 rate limit, and
    # 500/503 server-side blips. A 402 (no credit) or 404 (bad model) is
    # permanent, so it fails immediately rather than sleeping pointlessly.
    RETRY_STATUSES = frozenset({429, 500, 503})
    MAX_ATTEMPTS = 6
    BACKOFF_BASE_S = 2.0

    def __init__(self, api_key: str, model: str = "gemini-3.8-flash", timeout_s: int = 120,
                 max_attempts: int = MAX_ATTEMPTS):
        if not api_key:
            raise ProviderError("gemini: no API key configured")
        self._api_key = api_key
        self.model = model
        self.timeout_s = timeout_s
        self.max_attempts = max(1, max_attempts)

    def _retry_delay(self, resp, attempt: int) -> float:
        """Honour Retry-After when the server sends one, else exponential backoff."""
        if resp is not None and resp.status_code == 429 and self._per_minute_limit(resp):
            return 20.0 + 10.0 * attempt
        header = resp.headers.get("Retry-After") if resp is not None else None
        if header:
            try:
                # Cap it: a free-tier reset can be advertised as a whole minute,
                # and a scan should not block on a quota that is already spent.
                return min(float(header), 60.0)
            except ValueError:
                pass
        return self.BACKOFF_BASE_S * (2 ** attempt)

    # Shared across instances and threads: every call to the same key draws on
    # one per-minute allowance, so pace them instead of bursting into a 429.
    _pace_lock = None
    _next_slot = 0.0

    def _pace(self) -> None:
        import os
        import threading
        import time
        cls = GeminiProvider
        if cls._pace_lock is None:
            cls._pace_lock = threading.Lock()
        try:
            rpm = float(os.environ.get("GUARDIAN_GEMINI_RPM", "10"))
        except ValueError:
            rpm = 10.0
        if rpm <= 0:
            return
        with cls._pace_lock:
            now = time.monotonic()
            wait = max(0.0, cls._next_slot - now)
            cls._next_slot = max(now, cls._next_slot) + 60.0 / rpm
        if wait:
            time.sleep(wait)

    def _per_minute_limit(self, resp) -> bool:
        return "per minute" in (resp.text or "").casefold()

    def _quota_exhausted(self, resp) -> bool:
        """A hard quota/billing 429 will not recover through short retries."""
        if self._per_minute_limit(resp):
            return False  # resets within the minute; worth waiting for
        try:
            message = resp.json()["error"]["message"].casefold()
        except Exception:
            message = (resp.text or "").casefold()
        return any(term in message for term in
                   ("quota exceeded", "insufficient_quota", "billing", "current quota"))

    def complete(self, system: str, user: str) -> str:
        import time

        import httpx

        generation_config = {
            "responseFormat": {
                "text": {
                    "mimeType": "APPLICATION_JSON",
                    "schema": _gemini_response_schema(user),
                }
            }
        }
        if self.model.startswith(("gemini-3.", "gemini-4.")):
            # This is a bounded evidence-classification task. Low thinking
            # keeps the stronger hosted model responsive without spending
            # tokens on open-ended reasoning.
            generation_config["thinkingConfig"] = {"thinkingLevel": "low"}
        else:
            generation_config["temperature"] = 0
        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": generation_config,
        }
        url = self.ENDPOINT.format(model=self.model)
        for attempt in range(self.max_attempts):
            self._pace()
            try:
                resp = httpx.post(url, params={"key": self._api_key}, json=body,
                                  timeout=self.timeout_s)
            except Exception as e:
                raise ProviderError(f"gemini request failed: {type(e).__name__}") from None
            if resp.status_code == 200:
                break
            if (resp.status_code in self.RETRY_STATUSES
                    and attempt < self.max_attempts - 1
                    and not (resp.status_code == 429 and self._quota_exhausted(resp))):
                time.sleep(self._retry_delay(resp, attempt))
                continue
            raise ProviderError(f"gemini HTTP {resp.status_code}: {self._error_message(resp)}")
        try:
            parts = resp.json()["candidates"][0]["content"]["parts"]
            # Thinking models may return "thought" parts before the answer.
            text = "".join(p.get("text", "") for p in parts if not p.get("thought"))
        except Exception:
            raise ProviderError("gemini: unexpected response shape") from None
        if not text.strip():
            raise ProviderError("gemini: empty response")
        return text

    def _error_message(self, resp) -> str:
        """Google's error message, trimmed, with the key redacted defensively."""
        try:
            msg = resp.json()["error"]["message"]
        except Exception:
            msg = resp.text or ""
        return msg.replace(self._api_key, "<key>")[:300]


class OllamaProvider(Provider):
    name = "ollama"

    def __init__(self, base_url: str = "http://127.0.0.1:11434",
                 model: str = "qwen3:4b", timeout_s: int = 120):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout_s = timeout_s

    def check_ready(self) -> tuple[bool, str | None]:
        return ollama_model_status(self.base_url, self.model)

    def complete(self, system: str, user: str) -> str:
        import httpx

        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
            "stream": False,
            "think": False,
            "format": _ollama_response_schema(user),
            "options": {"temperature": 0, "num_ctx": 8192, "num_predict": 768},
        }
        try:
            resp = httpx.post(f"{self.base_url}/api/chat", json=body, timeout=self.timeout_s)
        except Exception as e:
            raise ProviderError(f"ollama request failed: {type(e).__name__}") from None
        if resp.status_code != 200:
            raise ProviderError(f"ollama HTTP {resp.status_code}")
        try:
            return resp.json()["message"]["content"]
        except Exception:
            raise ProviderError("ollama: unexpected response shape") from None


def build_provider(cfg: Config) -> Optional[Provider]:
    """Construct the configured provider, or None if the LLM is off/unconfigured."""
    llm: LLMConfig = cfg.llm
    if not llm.enabled:
        return None
    if llm.provider == "gemini":
        if not llm.api_key:
            return None
        return GeminiProvider(llm.api_key, model=llm.gemini_model, timeout_s=llm.timeout_s)
    if llm.provider == "ollama":
        provider = OllamaProvider(base_url=llm.base_url, model=llm.model,
                                  timeout_s=llm.timeout_s)
        ready, _ = provider.check_ready()
        return provider if ready else None
    return None
