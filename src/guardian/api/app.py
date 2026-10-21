"""FastAPI application for Driver Guardian.

Thin HTTP layer over the pipeline and manifest: submit scans (by server-side
path or upload), poll job progress, and read reports. All durable state lives
in the SQLite manifest, so the API process holds nothing it cannot rebuild.
The built React frontend (frontend/dist) is served at the root when present.
"""
from __future__ import annotations

import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ..config import Config, get_config
from ..reporting import build_report, job_outcome, render_markdown
from ..storage import Store
from .service import JobRunner, ScanNotReady

FRONTEND_DIST = Path(__file__).resolve().parents[3] / "frontend" / "dist"


class ScanRequest(BaseModel):
    path: str = Field(..., description="file or directory path on the server to scan")
    mode: str = Field("fast", pattern="^(fast|deep)$")
    ai: bool = Field(False, description="request a cited AI verdict over Ghidra evidence")


class ScanResponse(BaseModel):
    job_id: str


def create_app(cfg: Optional[Config] = None, *, serve_frontend: bool = True) -> FastAPI:
    cfg = cfg or get_config()
    runner = JobRunner(cfg, max_workers=max(1, cfg.ghidra.workers))

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        runner.shutdown()

    app = FastAPI(title="Driver Guardian", version="0.1.0", lifespan=lifespan,
                  description="Defensive Windows-driver triage: recursive discovery, "
                              "capability + YARA detection, Ghidra path analysis, "
                              "and optional evidence-cited AI verdicts.")
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"],
                       allow_headers=["*"])
    app.state.runner = runner
    app.state.cfg = cfg

    def store() -> Store:
        return runner.store

    def _job_or_404(s: Store, job_id: str) -> dict:
        job = s.get_job(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail=f"no such job: {job_id}")
        return job

    @app.get("/api/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.get("/api/config")
    def config() -> dict:
        return {
            **cfg.summary(),
            "ai_available": runner.ai_available,
            "ai_provider": runner.ai_provider,
            "ai_model": runner.ai_model,
            "ai_unavailable_reason": runner.ai_unavailable_reason,
        }

    @app.get("/api/dashboard")
    def dashboard(s: Store = Depends(store)) -> dict:
        return s.dashboard_counts()

    def _benchmark_dir() -> Path:
        return cfg.work_dir / "benchmarks"

    @app.get("/api/benchmarks")
    def benchmarks() -> list:
        """Index the benchmark runs on disk, newest first.

        Benchmarks are produced by the CLI (`guardian benchmark`), not by the
        API, so this only reads what is already there. The headline numbers are
        lifted out so the UI can list runs without fetching each one.
        """
        out = []
        for path in sorted(_benchmark_dir().glob("**/benchmark-*.json"), reverse=True):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue  # a partially written or hand-edited file is skipped, not fatal
            out.append({
                "id": path.stem,
                "run": path.parent.name,
                "modified": path.stat().st_mtime,
                "job_id": data.get("job_id"),
                "labelled": data.get("labelled"),
                "inconclusive": data.get("inconclusive"),
                "abstention_rate": data.get("abstention_rate"),
                "strict": data.get("strict"),
                "decided": data.get("decided"),
            })
        out.sort(key=lambda r: r["modified"], reverse=True)
        return out

    @app.get("/api/benchmarks/{benchmark_id}")
    def benchmark(benchmark_id: str) -> dict:
        """One full benchmark result, including the per-driver table."""
        # Resolve by matching the indexed files rather than joining user input
        # into a path, so no request can escape the benchmark directory.
        for path in _benchmark_dir().glob("**/benchmark-*.json"):
            if path.stem == benchmark_id:
                try:
                    return json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError) as e:
                    raise HTTPException(status_code=500,
                                        detail=f"unreadable benchmark: {type(e).__name__}") from None
        raise HTTPException(status_code=404, detail=f"no such benchmark: {benchmark_id}")

    @app.get("/api/jobs")
    def jobs(limit: int = 50, s: Store = Depends(store)) -> list:
        rows = s.list_jobs(limit=max(1, min(limit, 200)))
        for j in rows:
            # Outcome lets the UI tell apart scans of the same input at a glance.
            j["outcome"] = job_outcome(s, j) if j["status"] == "completed" else None
        return rows

    @app.post("/api/scan", response_model=ScanResponse)
    def scan(req: ScanRequest) -> ScanResponse:
        src = Path(req.path)
        if not src.exists():
            raise HTTPException(status_code=400, detail=f"path does not exist: {src}")
        try:
            return ScanResponse(job_id=runner.submit_path(src, mode=req.mode, ai=req.ai))
        except ScanNotReady as e:
            raise HTTPException(status_code=503, detail=str(e)) from None
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from None

    @app.post("/api/scan/upload", response_model=ScanResponse)
    async def scan_upload(file: UploadFile, mode: str = "fast", ai: bool = False) -> ScanResponse:
        if mode not in ("fast", "deep"):
            raise HTTPException(status_code=400, detail="mode must be 'fast' or 'deep'")
        try:
            runner.validate_options(mode, ai)
            data = await file.read()
            if not data:
                raise HTTPException(status_code=400, detail="uploaded file is empty")
            return ScanResponse(job_id=runner.submit_upload(file.filename or "upload.bin", data,
                                                            mode, ai=ai))
        except ScanNotReady as e:
            raise HTTPException(status_code=503, detail=str(e)) from None
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from None

    @app.get("/api/jobs/{job_id}")
    def job(job_id: str, s: Store = Depends(store)) -> dict:
        return _job_or_404(s, job_id)

    @app.get("/api/jobs/{job_id}/events")
    def events(job_id: str, after: int = 0, s: Store = Depends(store)) -> dict:
        _job_or_404(s, job_id)
        rows = s.events(job_id, after_id=after)
        last = rows[-1]["id"] if rows else after
        return {"events": rows, "last_id": last}

    @app.get("/api/jobs/{job_id}/report")
    def report(job_id: str, s: Store = Depends(store)) -> dict:
        _job_or_404(s, job_id)
        return build_report(s, job_id)

    @app.get("/api/jobs/{job_id}/report.md", response_class=PlainTextResponse)
    def report_markdown(job_id: str, s: Store = Depends(store)) -> str:
        _job_or_404(s, job_id)
        return render_markdown(build_report(s, job_id))

    if serve_frontend and FRONTEND_DIST.is_dir():
        app.mount("/", StaticFiles(directory=str(FRONTEND_DIST), html=True), name="frontend")
    else:
        @app.get("/", response_class=HTMLResponse)
        def index() -> str:
            return ("<h1>Driver Guardian API</h1>"
                    "<p>The API is running. Build the frontend (frontend/dist) to serve the UI "
                    "here, or open <a href='/docs'>/docs</a>.</p>")

    return app


app = create_app()
