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

from typing import Optional

from ..config import Config, LLMConfig


class ProviderError(RuntimeError):
    """A provider could not produce a response."""


class Provider:
    name = "base"
    model = "none"

    def complete(self, system: str, user: str) -> str:  # pragma: no cover - interface
        raise NotImplementedError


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
    MAX_ATTEMPTS = 4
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
        header = resp.headers.get("Retry-After") if resp is not None else None
        if header:
            try:
                # Cap it: a free-tier reset can be advertised as a whole minute,
                # and a scan should not block on a quota that is already spent.
                return min(float(header), 60.0)
            except ValueError:
                pass
        return self.BACKOFF_BASE_S * (2 ** attempt)

    def complete(self, system: str, user: str) -> str:
        import time

        import httpx

        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": {"temperature": 0, "responseMimeType": "application/json"},
        }
        url = self.ENDPOINT.format(model=self.model)
        for attempt in range(self.max_attempts):
            try:
                resp = httpx.post(url, params={"key": self._api_key}, json=body,
                                  timeout=self.timeout_s)
            except Exception as e:
                raise ProviderError(f"gemini request failed: {type(e).__name__}") from None
            if resp.status_code == 200:
                break
            if resp.status_code in self.RETRY_STATUSES and attempt < self.max_attempts - 1:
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
                 model: str = "qwen2.5-coder:7b", timeout_s: int = 120):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout_s = timeout_s

    def complete(self, system: str, user: str) -> str:
        import httpx

        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
            "stream": False,
            "format": "json",
            "options": {"temperature": 0},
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
        return OllamaProvider(base_url=llm.base_url, model=llm.model, timeout_s=llm.timeout_s)
    return None
