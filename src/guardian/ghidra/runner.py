"""Drive Ghidra headless analysis to produce code-level path evidence.

Stage-1 (pe_inspect + engine) can show that a driver *has* a dangerous
capability and *exposes* an interface, but not that the capability is
reachable from the device-control dispatch path, nor whether that path is
guarded. That requires following the call graph, which is what Ghidra does.

This module is the orchestration side only. It:

  * derives the API/check sets the analysis cares about from the capability
    catalog, so the Ghidra script and the Python engine never drift apart;
  * builds an ``analyzeHeadless`` command in a disposable project directory,
    with per-run heap and timeout bounds from :class:`Config`;
  * parses the JSON the script emits into the exact shape
    :func:`guardian.capabilities.engine.apply_path_evidence` consumes.

Command construction and result parsing are separated from the subprocess
call so they can be unit-tested without a Ghidra installation. The analysis
itself is performed by ``ghidra_scripts/DriverPathEvidence.java``.
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional

from ..capabilities.catalog import Catalog, load_catalog
from ..config import Config, get_config

GHIDRA_STAGE_VERSION = "2"
SCRIPT_NAME = "DriverPathEvidence.java"
# Resolve the shipped scripts directory relative to the project root.
SCRIPTS_DIR = Path(__file__).resolve().parents[3] / "ghidra_scripts"


@dataclass
class GhidraResult:
    ok: bool = False
    available: bool = False
    reason: Optional[str] = None
    duration_s: float = 0.0
    # Path dicts for apply_path_evidence(): each has category, api, function,
    # call_site, from_dispatch, checks[].
    paths: list = field(default_factory=list)
    dispatch_routines: list = field(default_factory=list)
    # False when no handler registration was recovered; paths are then
    # reported with from_dispatch=False and cannot upgrade a finding.
    dispatch_resolved: bool = False
    stdout_tail: Optional[str] = None
    returncode: Optional[int] = None

    def as_dict(self) -> dict:
        return asdict(self)


def script_config(catalog: Optional[Catalog] = None) -> dict:
    """The analysis target set, derived from the capability catalog.

    ``categories`` maps each catalogued API (lower-cased) to its category key,
    so the script can label a reachable call without its own copy of the list.
    ``checks`` maps each protection API to the protection name, so the script
    can record which guards sit on a path.
    """
    cat = catalog or load_catalog()
    categories: dict[str, str] = {}
    for c in cat.categories.values():
        for api in c.apis:
            # Use the engine's own lookup so an API listed under two categories
            # gets the same one here as in the static finding it must upgrade.
            categories[api.lower()] = cat.category_for(api).key
    checks: dict[str, str] = {}
    for name, apis in cat.protections.items():
        for api in apis:
            checks[api.lower()] = name
    return {
        "version": GHIDRA_STAGE_VERSION,
        "catalog_version": cat.version,
        # IRP major-function dispatch is the user-reachable entry; WDF uses
        # EvtIoDeviceControl registered via WdfIoQueueCreate.
        "dispatch_apis": ["IoCreateDevice", "IoCreateDeviceSecure", "WdfIoQueueCreate",
                          "WdfDeviceInitSetIoType", "IoCreateSymbolicLink"],
        "device_control_major": 14,  # IRP_MJ_DEVICE_CONTROL = 0x0E
        "internal_device_control_major": 15,
        "categories": categories,
        "checks": checks,
    }


def build_command(cfg: Config, binary: Path, project_dir: Path, config_path: Path,
                  output_path: Path) -> list[str]:
    """Build the analyzeHeadless argv for one binary.

    A fresh, named project per run keeps concurrent workers isolated and lets
    the OS reclaim everything when the temp directory is removed.
    """
    headless = cfg.ghidra.headless
    if headless is None:
        raise RuntimeError("Ghidra headless launcher is not configured")
    return [
        str(headless),
        str(project_dir),
        f"guardian_{binary.stem}",
        "-import", str(binary),
        "-scriptPath", str(SCRIPTS_DIR),
        "-postScript", SCRIPT_NAME, str(config_path), str(output_path),
        "-analysisTimeoutPerFile", str(cfg.ghidra.analysis_timeout_s),
        # Processor and loader are auto-detected from the PE header, so x86 and
        # ARM64 drivers are both handled. The project is deleted on completion.
        "-deleteProject",
        "-max-cpu", str(max(1, cfg.resources.physical_cpus // max(1, cfg.ghidra.workers))),
    ]


def _heap_env(cfg: Config) -> dict:
    """Environment for analyzeHeadless with a bounded JVM heap.

    Ghidra honours MAXMEM via its launch properties; setting it per-process
    keeps a batch of workers inside the configured memory budget.
    """
    env = dict(os.environ)
    env["MAXMEM"] = f"{cfg.ghidra.per_worker_heap_gb}G"
    return env


def parse_results(output_path: Path, catalog: Optional[Catalog] = None) -> tuple[list, list]:
    """Parse the script's JSON into (path_dicts, dispatch_routine_names).

    Unknown or miscategorised APIs are dropped rather than trusted: the
    category must exist in the current catalog for a path to count, so a stale
    script cannot inject findings for a category the engine no longer scores.
    """
    cat = catalog or load_catalog()
    raw = json.loads(output_path.read_text(encoding="utf-8"))
    paths: list[dict] = []
    for p in raw.get("paths", []):
        category = p.get("category")
        if category not in cat.categories:
            continue
        checks = [c for c in (p.get("checks") or []) if isinstance(c, str)]
        paths.append({
            "category": category,
            "api": p.get("api"),
            "function": p.get("function"),
            "call_site": p.get("call_site"),
            "from_dispatch": bool(p.get("from_dispatch")),
            "checks": checks,
            "depth": p.get("depth"),
        })
    dispatch = [d for d in raw.get("dispatch_routines", []) if isinstance(d, str)]
    return paths, dispatch


def analyze(binary: Path, cfg: Optional[Config] = None,
            catalog: Optional[Catalog] = None,
            runner=subprocess.run) -> GhidraResult:
    """Run headless Ghidra on ``binary`` and return parsed path evidence.

    ``runner`` is injectable for testing. The function never raises on a Ghidra
    failure: a timeout, crash or missing install is reported in ``reason`` so a
    deep scan degrades to the static result instead of aborting.
    """
    cfg = cfg or get_config()
    cat = catalog or load_catalog()
    res = GhidraResult()
    if not cfg.ghidra.available:
        res.reason = "Ghidra is not installed or analyzeHeadless was not found"
        return res
    if not (SCRIPTS_DIR / SCRIPT_NAME).exists():
        res.reason = f"analysis script missing: {SCRIPTS_DIR / SCRIPT_NAME}"
        return res
    res.available = True
    binary = Path(binary)
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="guardian_ghidra_") as tmp:
        tmpd = Path(tmp)
        project_dir = tmpd / "proj"
        project_dir.mkdir()
        config_path = tmpd / "config.json"
        output_path = tmpd / "evidence.json"
        config_path.write_text(json.dumps(script_config(cat)), encoding="utf-8")
        cmd = build_command(cfg, binary, project_dir, config_path, output_path)
        timeout = cfg.ghidra.analysis_timeout_s + 120  # wall-clock guard beyond Ghidra's own
        try:
            proc = runner(cmd, env=_heap_env(cfg), capture_output=True, text=True, timeout=timeout)
            res.returncode = proc.returncode
            res.stdout_tail = (proc.stdout or "")[-2000:]
        except subprocess.TimeoutExpired:
            res.reason = f"Ghidra analysis exceeded {timeout}s"
            res.duration_s = round(time.monotonic() - t0, 2)
            return res
        except Exception as e:
            res.reason = f"failed to launch Ghidra: {type(e).__name__}: {e}"
            res.duration_s = round(time.monotonic() - t0, 2)
            return res
        if not output_path.exists():
            res.reason = (f"Ghidra produced no evidence file (returncode {res.returncode}); "
                          f"tail: {res.stdout_tail}")
            res.duration_s = round(time.monotonic() - t0, 2)
            return res
        try:
            res.paths, res.dispatch_routines = parse_results(output_path, cat)
            res.dispatch_resolved = bool(
                json.loads(output_path.read_text(encoding="utf-8")).get("dispatch_resolved"))
            res.ok = True
        except Exception as e:
            res.reason = f"could not parse Ghidra output: {type(e).__name__}: {e}"
    res.duration_s = round(time.monotonic() - t0, 2)
    return res
