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
from .config import Config, get_config
from .discovery import DiscoveryEngine
from .storage import Store
from .yara_scan import YARA_SCAN_VERSION, YaraScanner

PIPELINE_VERSION = "2"
ANALYZE_RELEVANCE = ("driver", "efi_driver", "pe")


def static_cache_key(cfg: Optional[Config] = None,
                     scanner: Optional[YaraScanner] = None) -> str:
    cfg = cfg or get_config()
    scanner = scanner or YaraScanner(cfg.yara_rules_dir)
    return (f"pipe{PIPELINE_VERSION}-insp{INSPECT_VERSION}-eng{ENGINE_VERSION}"
            f"-cat{load_catalog().version}-yara{YARA_SCAN_VERSION}.{scanner.fingerprint()}")


def _analyze_one(store: Store, art: dict, key: str,
                 scanner: Optional[YaraScanner] = None) -> tuple[dict, bool]:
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
        result = {"inspection": insp.as_dict(), "assessment": a.as_dict(),
                  "yara": yr.as_dict() if yr else None}
        store.put_analysis(art["sha256"], "static", key, "ok", result,
                           duration=time.monotonic() - t0)
        return result, False
    except Exception as e:  # one bad binary must not stop the scan
        store.put_analysis(art["sha256"], "static", key, "error", None,
                           error=f"{type(e).__name__}: {e}", duration=time.monotonic() - t0)
        raise


def run_scan(input_path: str | Path, mode: str = "fast", store: Optional[Store] = None,
             cfg: Optional[Config] = None,
             progress: Optional[Callable[[str], None]] = None) -> str:
    """Scan a file or directory. Returns the job id."""
    cfg = cfg or get_config()
    store = store or Store(cfg.db_path)
    say = progress or (lambda _m: None)
    src = Path(input_path).resolve()
    if not src.exists():
        raise FileNotFoundError(f"scan input does not exist: {src}")
    if not (src.is_file() or src.is_dir()):
        raise ValueError(f"scan input is not a regular file or directory: {src}")
    jid = store.create_job(str(src), src.name, mode, {"mode": mode})
    store.update_job(jid, status="running", stage="discovery")
    t0 = time.monotonic()
    try:
        say(f"discovering {src}")
        stats = DiscoveryEngine(store, jid, cfg).run(src)
        say(f"discovered {stats.discovered} artifacts ({stats.unique} unique, "
            f"{stats.drivers} drivers)")

        store.update_job(jid, stage="static_analysis", stats={"discovery": stats.as_dict()})
        scanner = YaraScanner(cfg.yara_rules_dir)
        if not scanner.available:
            store.event(jid, "yara", f"YARA disabled: {scanner.reason}", "warning")
        key = static_cache_key(cfg, scanner)
        targets = [a for a in store.artifacts_for_job(jid)
                   if a["relevance"] in ANALYZE_RELEVANCE and a["sha256"]
                   and not a["duplicate_of"]]
        hits = errors = 0
        for n, art in enumerate(targets, 1):
            try:
                _, hit = _analyze_one(store, art, key, scanner)
                hits += hit
                store.update_artifact(art["id"], status="analyzed")
            except Exception as e:
                errors += 1
                store.update_artifact(art["id"], status="analysis_failed", error=str(e)[:2000])
                store.event(jid, "static", f"{art['name']}: analysis failed: {e}", "error")
            if n % 50 == 0:
                say(f"analyzed {n}/{len(targets)}")
        analysis = {"analyzed": len(targets), "cache_hits": hits, "errors": errors,
                    "cache_key": key}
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
                   progress: Optional[Callable[[str], None]] = None) -> tuple[str, dict, dict]:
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
        job_id = run_scan(input_path, mode=mode, store=active_store, cfg=cfg, progress=say)
        say("building report")
        report = build_report(active_store, job_id)
        paths = write_reports(report, output_dir)
        say(f"wrote reports to {Path(output_dir)}")
        return job_id, report, paths
    finally:
        if owns_store:
            active_store.close()
