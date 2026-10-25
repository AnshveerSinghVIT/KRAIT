"""Shared fixtures: an isolated Config/Store per test and a synthetic PE builder.

The synthetic PE is a structurally valid image with a single zero-filled
section and no imports. It contains no code and cannot do anything if run;
it exists only to exercise header validation and classification.
"""
from __future__ import annotations

import struct
from pathlib import Path

import pytest

from guardian.config import Config, set_config
from guardian.storage import Store


def make_pe(subsystem: int = 1, dll: bool = False, payload: bytes = b"", pe32_plus: bool = True) -> bytes:
    """Build a minimal valid PE. subsystem=1 (native) looks like a driver."""
    file_align = 0x200
    e_lfanew = 0x80
    opt_size = 0xF0 if pe32_plus else 0xE0
    sec_table_off = e_lfanew + 24 + opt_size
    headers_size = 0x200
    raw = (payload or b"\x00" * 16).ljust(file_align, b"\x00")
    raw_size = (len(raw) + file_align - 1) // file_align * file_align
    raw = raw.ljust(raw_size, b"\x00")

    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, e_lfanew)

    machine = 0x8664 if pe32_plus else 0x14C
    chars = 0x0002 | (0x2000 if dll else 0) | (0x0020 if pe32_plus else 0x0100)
    coff = b"PE\x00\x00" + struct.pack("<HHIIIHH", machine, 1, 0x5F000000, 0, 0, opt_size, chars)

    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, 0x20B if pe32_plus else 0x10B)
    struct.pack_into("<I", opt, 16, 0x1000)                     # AddressOfEntryPoint
    struct.pack_into("<I", opt, 32, 0x1000)                     # SectionAlignment
    struct.pack_into("<I", opt, 36, file_align)                 # FileAlignment
    struct.pack_into("<H", opt, 40, 6)                          # MajorOSVersion
    struct.pack_into("<H", opt, 48, 6)                          # MajorSubsystemVersion
    struct.pack_into("<I", opt, 56, 0x2000)                     # SizeOfImage
    struct.pack_into("<I", opt, 60, headers_size)               # SizeOfHeaders
    struct.pack_into("<H", opt, 68, subsystem)                  # Subsystem
    struct.pack_into("<I", opt, 108 if pe32_plus else 92, 16)   # NumberOfRvaAndSizes

    sec = bytearray(40)
    sec[0:8] = b".data\x00\x00\x00"
    struct.pack_into("<IIII", sec, 8, raw_size, 0x1000, raw_size, headers_size)
    struct.pack_into("<I", sec, 36, 0xC0000040)                 # initialized data, R/W

    hdr = bytes(dos) + coff + bytes(opt)
    assert len(hdr) == sec_table_off
    hdr = (hdr + bytes(sec)).ljust(headers_size, b"\x00")
    return hdr + raw


@pytest.fixture
def cfg(tmp_path: Path) -> Config:
    c = Config(work_dir=tmp_path / "work")
    return set_config(c)


@pytest.fixture
def store(cfg: Config) -> Store:
    s = Store(cfg.db_path)
    yield s
    s.close()


@pytest.fixture
def pe_bytes():
    return make_pe


@pytest.fixture(autouse=True)
def _no_gemini_pacing(monkeypatch):
    """The Gemini pacer sleeps to respect a per-minute quota; tests must not."""
    monkeypatch.setenv("GUARDIAN_GEMINI_RPM", "0")
