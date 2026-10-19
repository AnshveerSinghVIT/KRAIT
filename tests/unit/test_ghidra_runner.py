"""Ghidra runner: config derivation, command building, result parsing,
subprocess orchestration (mocked), and graceful degradation. These tests do
not require a Ghidra installation."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from guardian.config import Config, GhidraConfig
from guardian.ghidra import runner


def _cfg_with_ghidra(tmp_path: Path, available: bool = True) -> Config:
    cfg = Config(work_dir=tmp_path / "work")
    headless = tmp_path / "support" / "analyzeHeadless.bat"
    if available:
        headless.parent.mkdir(parents=True, exist_ok=True)
        headless.write_text("echo ghidra")
    cfg.ghidra = GhidraConfig(home=tmp_path, headless=headless if available else None)
    return cfg


def test_script_config_derives_from_catalog():
    sc = runner.script_config()
    assert sc["categories"]["mmmapiospace"] == "physical_memory"
    assert sc["categories"]["writemsr"] == "model_specific_registers"
    assert sc["checks"]["probeforread"] == "input_probing"
    assert sc["checks"]["iocreatedevicesecure"] == "secure_device_creation"
    # keys are lower-cased so the Ghidra side can match case-insensitively
    assert all(k == k.lower() for k in sc["categories"])


def test_script_config_agrees_with_engine_for_shared_apis():
    """An API listed under two categories must map to the one the static
    finding uses, or Ghidra paths for it can never upgrade that finding."""
    from guardian.capabilities import load_catalog
    cat = load_catalog()
    sc = runner.script_config(cat)
    for api, key in sc["categories"].items():
        assert key == cat.category_for(api).key, api


def test_build_command_shape(tmp_path):
    cfg = _cfg_with_ghidra(tmp_path)
    cmd = runner.build_command(cfg, tmp_path / "x.sys", tmp_path / "proj",
                               tmp_path / "config.json", tmp_path / "out.json")
    assert cmd[0] == str(cfg.ghidra.headless)
    assert "-import" in cmd and str(tmp_path / "x.sys") in cmd
    assert "-postScript" in cmd and runner.SCRIPT_NAME in cmd
    assert str(tmp_path / "out.json") in cmd
    assert "-deleteProject" in cmd


def test_parse_results_drops_unknown_category(tmp_path):
    out = tmp_path / "out.json"
    out.write_text(json.dumps({
        "dispatch_routines": ["DispatchDeviceControl", 5],
        "paths": [
            {"category": "physical_memory", "api": "MmMapIoSpace",
             "function": "DispatchDeviceControl", "call_site": "0x1400",
             "from_dispatch": True, "checks": [], "depth": 1},
            {"category": "not_a_real_category", "api": "Foo",
             "function": "F", "call_site": "0x2000", "from_dispatch": True, "checks": []},
            {"category": "io_port_access", "api": "READ_PORT_UCHAR",
             "function": "Helper", "call_site": "0x1500",
             "from_dispatch": True, "checks": ["input_probing", 7]},
        ],
    }))
    paths, dispatch = runner.parse_results(out)
    assert dispatch == ["DispatchDeviceControl"]  # non-string dropped
    cats = [p["category"] for p in paths]
    assert cats == ["physical_memory", "io_port_access"]
    assert paths[1]["checks"] == ["input_probing"]  # non-string check dropped


def test_analyze_unavailable_when_ghidra_missing(tmp_path):
    cfg = _cfg_with_ghidra(tmp_path, available=False)
    res = runner.analyze(tmp_path / "x.sys", cfg)
    assert not res.available and "not installed" in res.reason


def test_analyze_success_with_mocked_subprocess(tmp_path):
    cfg = _cfg_with_ghidra(tmp_path)
    binary = tmp_path / "driver.sys"
    binary.write_bytes(b"MZ")

    def fake_run(cmd, env=None, capture_output=True, text=True, timeout=None):
        # The output path is the arg right after SCRIPT_NAME + config path.
        out_path = Path(cmd[cmd.index(runner.SCRIPT_NAME) + 2])
        out_path.write_text(json.dumps({
            "dispatch_resolved": True,
            "dispatch_routines": ["DispatchControl"],
            "paths": [{"category": "physical_memory", "api": "MmMapIoSpace",
                       "function": "DispatchControl", "call_site": "0x1400",
                       "from_dispatch": True, "checks": [], "depth": 0}],
        }))
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    res = runner.analyze(binary, cfg, runner=fake_run)
    assert res.ok and res.available and res.dispatch_resolved
    assert res.dispatch_routines == ["DispatchControl"]
    assert res.paths[0]["category"] == "physical_memory" and res.paths[0]["checks"] == []


def test_analyze_handles_timeout(tmp_path):
    cfg = _cfg_with_ghidra(tmp_path)
    binary = tmp_path / "driver.sys"
    binary.write_bytes(b"MZ")

    def fake_run(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, kw.get("timeout"))

    res = runner.analyze(binary, cfg, runner=fake_run)
    assert res.available and not res.ok and "exceeded" in res.reason


def test_analyze_handles_no_output_file(tmp_path):
    cfg = _cfg_with_ghidra(tmp_path)
    binary = tmp_path / "driver.sys"
    binary.write_bytes(b"MZ")
    res = runner.analyze(binary, cfg,
                         runner=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, "boom", ""))
    assert res.available and not res.ok and "no evidence file" in res.reason


def test_shipped_java_script_exists():
    assert (runner.SCRIPTS_DIR / runner.SCRIPT_NAME).is_file()
