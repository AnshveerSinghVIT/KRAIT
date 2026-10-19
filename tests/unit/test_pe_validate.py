"""Structural PE header validation.

Every case is a synthetic header built in memory by the make_pe fixture.
"""
from __future__ import annotations

import io
import struct

from guardian.identification import validate_pe


def check(data: bytes, base: int = 0):
    return validate_pe(io.BytesIO(data), base, len(data) - base)


def test_accepts_64bit_native_image(pe_bytes):
    r = check(pe_bytes(subsystem=1))
    assert r.valid
    assert r.is_pe32_plus and r.machine == "x64" and r.is_native
    assert r.num_sections == 1 and r.section_names == [".data"]


def test_accepts_32bit_console_image(pe_bytes):
    r = check(pe_bytes(subsystem=3, pe32_plus=False))
    assert r.valid and not r.is_pe32_plus
    assert r.machine == "x86" and not r.is_native


def test_reports_dll_characteristic(pe_bytes):
    assert check(pe_bytes(subsystem=2, dll=True)).is_dll


def test_rejects_short_input():
    assert not check(b"MZ").valid


def test_rejects_wrong_start_marker(pe_bytes):
    data = bytearray(pe_bytes())
    data[0:2] = b"ZM"
    assert not check(bytes(data)).valid


def test_rejects_broken_pe_marker(pe_bytes):
    data = bytearray(pe_bytes())
    data[0x80:0x84] = b"QQ\x00\x00"
    assert "signature" in check(bytes(data)).reason


def test_rejects_header_offset_past_end(pe_bytes):
    data = bytearray(pe_bytes())
    struct.pack_into("<I", data, 0x3C, 0x7FFFFFFF)
    assert "e_lfanew" in check(bytes(data)).reason


def test_rejects_unknown_optional_header_magic(pe_bytes):
    data = bytearray(pe_bytes())
    struct.pack_into("<H", data, 0x80 + 24, 0x4321)
    assert "magic" in check(bytes(data)).reason


def test_rejects_implausible_section_count(pe_bytes):
    data = bytearray(pe_bytes())
    struct.pack_into("<H", data, 0x80 + 6, 0)
    assert "section count" in check(bytes(data)).reason

    struct.pack_into("<H", data, 0x80 + 6, 500)
    assert "section count" in check(bytes(data)).reason


def test_rejects_unknown_machine(pe_bytes):
    data = bytearray(pe_bytes())
    struct.pack_into("<H", data, 0x80 + 4, 0xDEAD)
    assert "machine" in check(bytes(data)).reason


def test_rejects_headers_without_section_payload(pe_bytes):
    """Only the headers are present, so the section's raw data is missing."""
    assert not check(pe_bytes()[:0x200]).valid


def test_flags_partially_present_section(pe_bytes):
    r = check(pe_bytes()[:0x200 + 0x80])
    assert r.valid and r.truncated


def test_flags_trailing_data_as_overlay(pe_bytes):
    r = check(pe_bytes() + b"EXTRA" * 100)
    assert r.valid and r.has_overlay and not r.truncated


def test_validates_image_located_at_an_offset(pe_bytes):
    blob = b"\x5a" * 777 + pe_bytes()
    assert check(blob, base=777).valid
    assert not check(blob, base=0).valid


def test_raw_extent_covers_headers_and_sections(pe_bytes):
    body = pe_bytes()
    r = check(body + b"\x99" * 50)
    assert r.raw_extent == len(body)
