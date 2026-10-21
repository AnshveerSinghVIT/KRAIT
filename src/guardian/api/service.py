"""Background scan execution for the API.

Scans are long-running, so an HTTP request pre-creates the job row, returns its
id immediately, and the actual discovery/analysis runs on a bounded thread
pool. Progress and results are read back from the manifest (:class:`Store`),
which is safe to share across threads: it keeps one SQLite connection per
thread and serialises writes.
"""
from __future__ import annotations

import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import Optional

from ..config import Config, LLMConfig, get_config
from ..pipeline import run_and_report
from ..storage import Store
from ..verdict.providers import ollama_model_status


class ScanNotReady(RuntimeError):
    """A requested analysis stage is unavailable on this server."""


class JobRunner:
    def __init__(self, cfg: Optional[Config] = None, max_workers: int = 1):
        self.cfg = cfg or get_config()
        self.store = Store(self.cfg.db_path)
        self._pool = ThreadPoolExecutor(max_workers=max_workers,
                                        thread_name_prefix="guardian-scan")
        self._report_dir = self.cfg.work_dir / "reports"
        self._upload_dir = self.cfg.work_dir / "uploads"
        self._ai_cache_key = None
        self._ai_cache_until = 0.0
        self._ai_cache_value = (False, "AI status has not been checked.")

    # ---- submission ----------------------------------------------------
    @property
    def ai_available(self) -> bool:
        """Whether the configured Gemini or local Ollama model can run."""
        return self._resolve_ai_config()[0] is not None

    @property
    def ai_provider(self) -> Optional[str]:
        cfg, _ = self._resolve_ai_config()
        return cfg.provider if cfg else None

    @property
    def ai_model(self) -> Optional[str]:
        cfg, _ = self._resolve_ai_config()
        if not cfg:
            return None
        return cfg.gemini_model if cfg.provider == "gemini" else cfg.model

    @property
    def ai_unavailable_reason(self) -> Optional[str]:
        _, reason = self._resolve_ai_config()
        return reason

    def _resolve_ai_config(self) -> tuple[Optional[LLMConfig], Optional[str]]:
        """Choose a ready provider for an explicit AI scan request.

        A configured provider is respected. When AI is enabled from the UI but
        no provider was selected globally, a Gemini key wins; otherwise a
        ready local Ollama model is used. Readiness is cached briefly because
        the UI polls this endpoint while it is open.
        """
        llm = self.cfg.llm
        if llm.enabled and llm.provider == "gemini":
            if llm.api_key:
                return replace(llm, enabled=True), None
            return None, "Gemini is selected, but GEMINI_API_KEY is not configured."
        if llm.enabled and llm.provider == "ollama":
            return self._ollama_config(llm)
        if llm.api_key:
            return replace(llm, enabled=True, provider="gemini"), None
        return self._ollama_config(llm)

    def _ollama_config(self, llm: LLMConfig) -> tuple[Optional[LLMConfig], Optional[str]]:
        key = (llm.base_url, llm.model)
        now = time.monotonic()
        if key == self._ai_cache_key and now < self._ai_cache_until:
            ready, reason = self._ai_cache_value
        else:
            ready, reason = ollama_model_status(llm.base_url, llm.model)
            self._ai_cache_key = key
            self._ai_cache_until = now + 10.0
            self._ai_cache_value = (ready, reason)
        if ready:
            return replace(llm, enabled=True, provider="ollama"), None
        return None, (f"No AI provider is ready. Add GEMINI_API_KEY or run "
                      f"`ollama pull {llm.model}`. Ollama: {reason}")

    def _job_config(self, ai: bool) -> Config:
        """Select the requested provider without silently disabling AI."""
        if ai:
            ai_cfg, reason = self._resolve_ai_config()
            if ai_cfg is None:
                raise ScanNotReady(reason or "No AI provider is ready.")
            return replace(self.cfg, llm=ai_cfg)
        return replace(self.cfg, llm=LLMConfig(enabled=False))

    def validate_options(self, mode: str, ai: bool) -> None:
        if mode not in ("fast", "deep"):
            raise ValueError("mode must be 'fast' or 'deep'")
        if mode == "deep" and not self.cfg.ghidra.available:
            raise ScanNotReady("Deep analysis requires Ghidra, but analyzeHeadless is unavailable.")
        if ai and mode != "deep":
            raise ValueError("AI verdicts require deep mode so the model can use Ghidra paths.")
        if ai and not self.ai_available:
            raise ScanNotReady(self.ai_unavailable_reason or "No AI provider is ready.")

    def submit_path(self, input_path: str | Path, mode: str = "fast", ai: bool = False) -> str:
        self.validate_options(mode, ai)
        src = Path(input_path)
        use_ai = ai
        jid = self.store.create_job(str(src), src.name, mode,
                                    {"mode": mode, "source": "path", "ai": use_ai})
        self._pool.submit(self._run, jid, src, mode, use_ai)
        return jid

    def save_upload(self, filename: str, data: bytes) -> Path:
        safe = Path(filename).name or "upload.bin"
        dest_dir = self._upload_dir / uuid.uuid4().hex[:12]
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / safe
        dest.write_bytes(data)
        return dest

    def submit_upload(self, filename: str, data: bytes, mode: str = "fast",
                      ai: bool = False) -> str:
        self.validate_options(mode, ai)
        dest = self.save_upload(filename, data)
        use_ai = ai
        jid = self.store.create_job(str(dest), dest.name, mode,
                                    {"mode": mode, "source": "upload", "ai": use_ai})
        self._pool.submit(self._run, jid, dest, mode, use_ai)
        return jid

    def _run(self, job_id: str, src: Path, mode: str, ai: bool = False) -> None:
        # A dedicated Store per worker thread keeps connections thread-local.
        store = Store(self.cfg.db_path)
        try:
            # Passing job_id reuses the pre-created row instead of making a new one.
            run_and_report(src, self._report_dir, mode=mode, store=store,
                           cfg=self._job_config(ai),
                           progress=lambda m: store.event(job_id, "progress", m),
                           job_id=job_id)
        except Exception as e:  # already recorded on the job row by run_scan
            store.event(job_id, "pipeline", f"scan crashed: {type(e).__name__}: {e}", "error")
        finally:
            store.close()

    # ---- reads ---------------------------------------------------------
    def shutdown(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)
        self.store.close()
