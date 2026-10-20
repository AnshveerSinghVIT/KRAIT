"""Gemini transient-failure handling.

A benchmark run calls the provider once per driver in a tight loop, so a
free-tier per-minute limit is hit routinely. Retrying the transient statuses is
what keeps such a run a measurement of the model rather than of the fallback.
"""
from __future__ import annotations

import httpx
import pytest

from guardian.verdict.providers import GeminiProvider, ProviderError


def _resp(status: int, *, text: str = "ok", headers: dict | None = None) -> httpx.Response:
    body = ({"candidates": [{"content": {"parts": [{"text": text}]}}]} if status == 200
            else {"error": {"message": "boom"}})
    return httpx.Response(status, json=body, headers=headers or {},
                          request=httpx.Request("POST", "https://example.invalid"))


@pytest.fixture
def no_sleep(monkeypatch):
    """Assert on the backoff without actually waiting for it."""
    slept: list[float] = []
    monkeypatch.setattr("time.sleep", slept.append)
    return slept


def _patch_post(monkeypatch, responses: list[httpx.Response]) -> list[int]:
    calls: list[int] = []

    def fake_post(url, **kwargs):
        calls.append(1)
        return responses[min(len(calls) - 1, len(responses) - 1)]

    monkeypatch.setattr(httpx, "post", fake_post)
    return calls


def test_rate_limit_is_retried_then_succeeds(monkeypatch, no_sleep):
    calls = _patch_post(monkeypatch, [_resp(429), _resp(429), _resp(200, text="verdict")])
    assert GeminiProvider("k").complete("sys", "user") == "verdict"
    assert len(calls) == 3
    # Exponential, not a flat sleep.
    assert no_sleep == [2.0, 4.0]


def test_retry_gives_up_and_reports_the_status(monkeypatch, no_sleep):
    calls = _patch_post(monkeypatch, [_resp(429)])
    with pytest.raises(ProviderError, match="gemini HTTP 429"):
        GeminiProvider("k", max_attempts=3).complete("sys", "user")
    assert len(calls) == 3


def test_retry_after_header_is_honoured_and_capped(monkeypatch, no_sleep):
    _patch_post(monkeypatch, [_resp(429, headers={"Retry-After": "900"}), _resp(200)])
    GeminiProvider("k").complete("sys", "user")
    assert no_sleep == [60.0]  # capped, not fifteen minutes


@pytest.mark.parametrize("status", [402, 404, 400])
def test_permanent_failures_are_not_retried(monkeypatch, no_sleep, status):
    """No credit or a bad model name will not fix itself; fail fast."""
    calls = _patch_post(monkeypatch, [_resp(status)])
    with pytest.raises(ProviderError, match=f"gemini HTTP {status}"):
        GeminiProvider("k").complete("sys", "user")
    assert len(calls) == 1
    assert no_sleep == []
