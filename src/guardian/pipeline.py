"""End-to-end scan: discovery followed by per-content static analysis.

Analysis runs once per unique SHA-256. Results are cached in the manifest
under a key that embeds every version that affects them, so a catalog or
engine change invalidates old results instead of silently reusing them.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Callable, Optional

from .capabilities import ENGINE_VERSION, INSPECT_VERSION, assess, inspect, load_catalog
from .capabilities.engine import apply_path_evidence
from .config import Config, get_config
from .discovery import DiscoveryEngine
from .ghidra import GHIDRA_STAGE_VERSION
from .storage import Store
from .verdict import VERDICT_VERSION, build_provider, decide
from .yara_scan import YARA_SCAN_VERSION, YaraScanner

PIPELINE_VERSION = "2"
ANALYZE_RELEVANCE = ("driver", "efi_driver", "pe")
DEEP_RELEVANCE = ("driver", "efi_driver")  # code-path analysis only for drivers


def static_cache_key(cfg: Optional[Config] = None,
                     scanner: Optional[YaraScanner] = None, deep: bool = False) -> str:
    cfg = cfg or get_config()
    scanner = scanner or YaraScanner(cfg.yara_rules_dir)
    key = (f"pipe{PIPELINE_VERSION}-insp{INSPECT_VERSION}-eng{ENGINE_VERSION}"
           f"-cat{load_catalog().version}-yara{YARA_SCAN_VERSION}.{scanner.fingerprint()}"
           f"-verdict{VERDICT_VERSION}")
    if deep:
        key += f"-ghidra{GHIDRA_STAGE_VERSION}"
    if cfg.llm.configured:
        # Only when the LLM actually runs: its verdict is non-deterministic, so
        # a config change must not reuse a cached deterministic-only result.
        key += f"-llm.{cfg.llm.fingerprint()}"
    return key


def _ghidra_evidence(store: Store, path: Path, sha256: str, cfg: Config) -> Optional[dict]:
    """Return cached-or-fresh Ghidra path evidence for one driver, or None.

    Ghidra is expensive, so raw evidence is cached under its own stage keyed by
    the script/catalog version and reused across scans and across the static
    cache key. A Ghidra failure returns None and is recorded, never raised.
    """
    from .ghidra import analyze  # lazy: avoids importing subprocess machinery in fast scans
    gkey = f"ghidra{GHIDRA_STAGE_VERSION}-cat{load_catalog().version}"
    cached = store.get_analysis(sha256, "ghidra", gkey)
    if cached and cached["status"] == "ok":
        return cached["result"]
    t0 = time.monotonic()
    g = analyze(path, cfg)
    store.put_analysis(sha256, "ghidra", gkey, "ok" if g.ok else "error",
                       g.as_dict(), error=g.reason if not g.ok else None,
                       duration=time.monotonic() - t0)
    return g.as_dict() if g.ok else None


def _analyze_one(store: Store, art: dict, key: str,
                 scanner: Optional[YaraScanner] = None,
                 cfg: Optional[Config] = None, deep: bool = False,
                 provider=None) -> tuple[dict, bool]:
    """Return (result, cache_hit) for one artifact's content."""
    cached = store.get_analysis(art["sha256"], "static", key)
    if cached and cached["status"] == "ok":
        return cached["result"], True
    t0 = time.monotonic()
    try:
        path = Path(art["stored_path"])
        insp = inspect(path, art["sha256"])
        yr = scanner.scan_file(path) if scanner is not None else None
        a = assess(insp,
                   known_vulnerable=bool(yr and yr.known_vulnerable),
                   yara_matches=yr.match_names() if yr else None,
                   known_vulnerable_rules=yr.authoritative_rules if yr else None)
        ghidra_result = None
        if deep and cfg is not None and cfg.ghidra.available \
                and insp.ok and art["relevance"] in DEEP_RELEVANCE:
            ghidra_result = _ghidra_evidence(store, path, art["sha256"], cfg)
            if ghidra_result and ghidra_result.get("paths"):
                apply_path_evidence(a, ghidra_result["paths"])
        assessment = a.as_dict()
        verdict = decide(assessment, cfg, provider=provider).as_dict()
        result = {"inspection": insp.as_dict(), "assessment": assessment,
                  "yara": yr.as_dict() if yr else None, "ghidra": ghidra_result,
                  "verdict": verdict}
        store.put_analysis(art["sha256"], "static", key, "ok", result,
                           duration=time.monotonic() - t0)
        return result, False
    except Exception as e:  # one bad binary must not stop the scan
        store.put_analysis(art["sha256"], "static", key, "error", None,
                           error=f"{type(e).__name__}: {e}", duration=time.monotonic() - t0)
        raise


def run_scan(input_path: str | Path, mode: str = "fast", store: Optional[Store] = None,
             cfg: Optional[Config] = None,
             progress: Optional[Callable[[str], None]] = None,
             job_id: Optional[str] = None) -> str:
    """Scan a file or directory. Returns the job id.

    ``job_id`` lets a caller (such as the API) pre-create the job row, return
    its id to the client, and run this synchronously in a background thread.
    """
    cfg = cfg or get_config()
    store = store or Store(cfg.db_path)
    say = progress or (lambda _m: None)
    src = Path(input_path).resolve()
    if not src.exists():
        if job_id is not None:
            store.update_job(job_id, status="failed", error=f"scan input does not exist: {src}")
        raise FileNotFoundError(f"scan input does not exist: {src}")
    if not (src.is_file() or src.is_dir()):
        if job_id is not None:
            store.update_job(job_id, status="failed",
                             error=f"scan input is not a regular file or directory: {src}")
        raise ValueError(f"scan input is not a regular file or directory: {src}")
    jid = job_id or store.create_job(str(src), src.name, mode, {"mode": mode})
    store.update_job(jid, status="running", stage="discovery")
    t0 = time.monotonic()
    try:
        say(f"discovering {src}")
        stats = DiscoveryEngine(store, jid, cfg).run(src)
        say(f"discovered {stats.discovered} artifacts ({stats.unique} unique, "
            f"{stats.drivers} drivers)")

        deep = mode == "deep"
        if deep and not cfg.ghidra.available:
            deep = False
            store.event(jid, "ghidra", "deep mode requested but Ghidra is not available; "
                        "running static analysis only", "warning")
        store.update_job(jid, stage="deep_analysis" if deep else "static_analysis",
                         stats={"discovery": stats.as_dict()})
        scanner = YaraScanner(cfg.yara_rules_dir)
        if not scanner.available:
            store.event(jid, "yara", f"YARA disabled: {scanner.reason}", "warning")
        provider = build_provider(cfg)
        if cfg.llm.enabled and provider is None:
            store.event(jid, "verdict", "LLM verdict enabled but provider is not configured; "
                        "using deterministic verdict", "warning")
        key = static_cache_key(cfg, scanner, deep=deep)
        targets = [a for a in store.artifacts_for_job(jid)
                   if a["relevance"] in ANALYZE_RELEVANCE and a["sha256"]
                   and not a["duplicate_of"]]
        hits = errors = 0
        total = len(targets)
        for n, art in enumerate(targets, 1):
            # Structured progress on the job row (what the UI polls) plus a
            # readable line in the event log. Deep analysis takes ~30 s per
            # driver, so per-target progress is what keeps a long scan legible.
            store.update_job(jid, stats={"discovery": stats.as_dict(), "progress": {
                "done": n - 1, "total": total, "current": art["name"],
                "relevance": art["relevance"], "deep": deep}})
            say(f"analyzing {art['name']} ({n}/{total})")
            try:
                _, hit = _analyze_one(store, art, key, scanner, cfg, deep, provider)
                hits += hit
                store.update_artifact(art["id"], status="analyzed")
            except Exception as e:
                errors += 1
                store.update_artifact(art["id"], status="analysis_failed", error=str(e)[:2000])
                store.event(jid, "static", f"{art['name']}: analysis failed: {e}", "error")
        analysis = {"analyzed": len(targets), "cache_hits": hits, "errors": errors,
                    "cache_key": key, "deep": deep}
        say(f"analyzed {len(targets)} unique binaries ({hits} from cache, {errors} errors)")
        store.update_job(jid, status="completed", stage="done",
                         stats={"discovery": stats.as_dict(), "analysis": analysis,
                                "duration_s": round(time.monotonic() - t0, 2)})
    except Exception as e:
        store.update_job(jid, status="failed", error=f"{type(e).__name__}: {e}")
        store.event(jid, "pipeline", f"scan failed: {e}", "error")
        raise
    return jid


def run_and_report(input_path: str | Path, output_dir: str | Path, mode: str = "fast",
                   store: Optional[Store] = None, cfg: Optional[Config] = None,
                   progress: Optional[Callable[[str], None]] = None,
                   job_id: Optional[str] = None) -> tuple[str, dict, dict]:
    """Run a scan and persist JSON and Markdown reports for its completed job.

    Reporting is imported lazily because the reporting module uses the static
    cache-key constants defined in this module. The caller owns any supplied
    ``Store`` and is therefore responsible for closing it.
    """
    cfg = cfg or get_config()
    active_store = store or Store(cfg.db_path)
    owns_store = store is None
    say = progress or (lambda _m: None)
    from .reporting import build_report, write_reports
    try:
        job_id = run_scan(input_path, mode=mode, store=active_store, cfg=cfg, progress=say,
                          job_id=job_id)
        say("building report")
        report = build_report(active_store, job_id)
        paths = write_reports(report, output_dir)
        say(f"wrote reports to {Path(output_dir)}")
        return job_id, report, paths
    finally:
        if owns_store:
            active_store.close()
