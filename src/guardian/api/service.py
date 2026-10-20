"""Background scan execution for the API.

Scans are long-running, so an HTTP request pre-creates the job row, returns its
id immediately, and the actual discovery/analysis runs on a bounded thread
pool. Progress and results are read back from the manifest (:class:`Store`),
which is safe to share across threads: it keeps one SQLite connection per
thread and serialises writes.
"""
from __future__ import annotations

import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import Optional

from ..config import Config, LLMConfig, get_config
from ..pipeline import run_and_report
from ..storage import Store


class JobRunner:
    def __init__(self, cfg: Optional[Config] = None, max_workers: int = 1):
        self.cfg = cfg or get_config()
        self.store = Store(self.cfg.db_path)
        self._pool = ThreadPoolExecutor(max_workers=max_workers,
                                        thread_name_prefix="guardian-scan")
        self._report_dir = self.cfg.work_dir / "reports"
        self._upload_dir = self.cfg.work_dir / "uploads"

    # ---- submission ----------------------------------------------------
    @property
    def ai_available(self) -> bool:
        """Whether an AI verdict can be requested (a Gemini key is configured)."""
        return bool(self.cfg.llm.api_key)

    def _job_config(self, ai: bool) -> Config:
        """Per-job config: the server's settings, with the AI verdict on or off.

        Lets each scan choose its depth from the UI instead of the whole server
        being started with --llm. Without a key the request quietly degrades
        to the deterministic verdict, and the job options record that.
        """
        if ai and self.ai_available:
            return replace(self.cfg, llm=LLMConfig(enabled=True, provider="gemini",
                                                   gemini_model=self.cfg.llm.gemini_model))
        return replace(self.cfg, llm=LLMConfig(enabled=False))

    def submit_path(self, input_path: str | Path, mode: str = "fast", ai: bool = False) -> str:
        src = Path(input_path)
        use_ai = ai and self.ai_available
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
        dest = self.save_upload(filename, data)
        use_ai = ai and self.ai_available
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
