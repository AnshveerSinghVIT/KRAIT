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
from pathlib import Path
from typing import Optional

from ..config import Config, get_config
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
    def submit_path(self, input_path: str | Path, mode: str = "fast") -> str:
        src = Path(input_path)
        jid = self.store.create_job(str(src), src.name, mode, {"mode": mode, "source": "path"})
        self._pool.submit(self._run, jid, src, mode)
        return jid

    def save_upload(self, filename: str, data: bytes) -> Path:
        safe = Path(filename).name or "upload.bin"
        dest_dir = self._upload_dir / uuid.uuid4().hex[:12]
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / safe
        dest.write_bytes(data)
        return dest

    def submit_upload(self, filename: str, data: bytes, mode: str = "fast") -> str:
        dest = self.save_upload(filename, data)
        jid = self.store.create_job(str(dest), dest.name, mode,
                                    {"mode": mode, "source": "upload"})
        self._pool.submit(self._run, jid, dest, mode)
        return jid

    def _run(self, job_id: str, src: Path, mode: str) -> None:
        # A dedicated Store per worker thread keeps connections thread-local.
        store = Store(self.cfg.db_path)
        try:
            # Passing job_id reuses the pre-created row instead of making a new one.
            run_and_report(src, self._report_dir, mode=mode, store=store, cfg=self.cfg,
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
