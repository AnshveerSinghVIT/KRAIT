"""The Ghidra Java script must compile against the installed Ghidra jars.

Ghidra reports a script that fails to compile as a confusing runtime
ClassNotFoundException, so a syntax error would otherwise only surface mid-scan
with every deep analysis silently falling back to static. This catches it in
CI/dev whenever a JDK and a Ghidra install are present; it skips otherwise.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from guardian.config import Config
from guardian.ghidra.runner import SCRIPT_NAME, SCRIPTS_DIR


def _javac() -> str | None:
    cand = shutil.which("javac")
    if cand:
        return cand
    for base in (os.environ.get("JAVA_HOME"), r"C:\Program Files\Java\jdk-22"):
        if base and (Path(base) / "bin" / "javac.exe").exists():
            return str(Path(base) / "bin" / "javac.exe")
    return None


def test_driver_path_evidence_compiles(tmp_path):
    javac = _javac()
    if javac is None:
        pytest.skip("javac not available")
    ghidra = Config().ghidra.home
    if ghidra is None:
        pytest.skip("Ghidra install not found")

    jars = []
    for sub in ("Features/Base/lib", "Features/Decompiler/lib"):
        jars += (ghidra / "Ghidra" / sub).glob("*.jar")
    for fw in (ghidra / "Ghidra" / "Framework").glob("*/lib"):
        jars += fw.glob("*.jar")
    if not jars:
        pytest.skip("no Ghidra jars found to compile against")

    proc = subprocess.run(
        [javac, "-cp", os.pathsep.join(str(j) for j in jars),
         "-d", str(tmp_path), str(SCRIPTS_DIR / SCRIPT_NAME)],
        capture_output=True, text=True, timeout=180)
    assert proc.returncode == 0, f"{SCRIPT_NAME} failed to compile:\n{proc.stderr}"
    assert (tmp_path / "DriverPathEvidence.class").exists()
