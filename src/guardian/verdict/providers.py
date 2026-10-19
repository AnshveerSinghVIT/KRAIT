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

    def __init__(self, api_key: str, model: str = "gemini-3.8-flash", timeout_s: int = 120):
        if not api_key:
            raise ProviderError("gemini: no API key configured")
        self._api_key = api_key
        self.model = model
        self.timeout_s = timeout_s

    def complete(self, system: str, user: str) -> str:
        import httpx

        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": {"temperature": 0, "responseMimeType": "application/json"},
        }
        url = self.ENDPOINT.format(model=self.model)
        try:
            resp = httpx.post(url, params={"key": self._api_key}, json=body,
                              timeout=self.timeout_s)
        except Exception as e:
            raise ProviderError(f"gemini request failed: {type(e).__name__}") from None
        if resp.status_code != 200:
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
