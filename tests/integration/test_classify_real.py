"""Driver-vs-native-program classification on real Windows binaries (read-only).

Regression for a bug where drivers importing only kernel modules missing from
the allow-list (pciidex.sys, lxcore.sys) were labelled 'not a driver'.
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from guardian.discovery import classify
from guardian.identification import identify

SYS = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"

DRIVERS = ["drivers/pciide.sys", "drivers/intelide.sys", "drivers/ntfs.sys", "drivers/tcpip.sys"]
NATIVE_USER = ["smss.exe", "autochk.exe"]


@pytest.mark.parametrize("rel", DRIVERS)
def test_real_drivers_are_drivers(rel):
    p = SYS / rel
    if not p.exists():
        pytest.skip(f"{p} not present")
    assert classify(p, identify(p)).label == "driver"


@pytest.mark.parametrize("rel", NATIVE_USER)
def test_native_user_programs_are_not_drivers(rel):
    p = SYS / rel
    if not p.exists():
        pytest.skip(f"{p} not present")
    r = classify(p, identify(p))
    assert r.label == "pe", r.reason
