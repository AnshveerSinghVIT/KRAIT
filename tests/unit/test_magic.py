"""Content-based file identification.

Content decides the kind; the extension only decides whether we flag a
mismatch. Archive fixtures are built at test time, never checked in.
"""
from __future__ import annotations

import bz2
import gzip
import io
import lzma
import os
import tarfile
import zipfile

import pytest

from guardian.identification import FileKind, identify


def write(tmp_path, name: str, data: bytes):
    p = tmp_path / name
    p.write_bytes(data)
    return p


def zip_blob() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.txt", "hello")
    return buf.getvalue()


def tar_blob() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        info = tarfile.TarInfo("a.txt")
        payload = b"hello"
        info.size = len(payload)
        t.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


# ---- containers ---------------------------------------------------------

# Each case is (filename, factory, expected kind). Factories keep the archive
# bytes out of the pytest test id, which must stay short enough for the
# PYTEST_CURRENT_TEST environment variable.
CONTAINER_CASES = [
    ("a.zip", zip_blob, FileKind.ZIP),
    ("a.tar", tar_blob, FileKind.TAR),
    ("a.gz", lambda: gzip.compress(b"hello"), FileKind.GZIP),
    ("a.bz2", lambda: bz2.compress(b"hello"), FileKind.BZIP2),
    ("a.xz", lambda: lzma.compress(b"hello"), FileKind.XZ),
    ("a.7z", lambda: b"7z\xbc\xaf\x27\x1c" + b"\x00" * 60, FileKind.SEVENZIP),
    ("a.rar", lambda: b"Rar!\x1a\x07\x00" + b"\x00" * 60, FileKind.RAR),
    ("a.cab", lambda: b"MSCF" + b"\x00" * 60, FileKind.CAB),
    ("a.msi", lambda: b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 60, FileKind.OLE),
]


@pytest.mark.parametrize("name,factory,kind", CONTAINER_CASES,
                         ids=[c[2].value for c in CONTAINER_CASES])
def test_container_formats(tmp_path, name, factory, kind):
    ident = identify(write(tmp_path, name, factory()))
    assert ident.kind is kind
    assert ident.is_container
    assert not ident.extension_mismatch


def test_iso_detected_by_volume_descriptor(tmp_path):
    blob = bytearray(0x9000)
    blob[0x8001:0x8006] = b"CD001"
    assert identify(write(tmp_path, "d.iso", bytes(blob))).kind is FileKind.ISO


# ---- PE ------------------------------------------------------------------

def test_driver_image(tmp_path, pe_bytes):
    ident = identify(write(tmp_path, "hw.sys", pe_bytes(subsystem=1)))
    assert ident.kind is FileKind.PE and ident.driver_like
    assert ident.pe.valid and not ident.extension_mismatch
    assert "driver" in ident.description


def test_user_mode_image(tmp_path, pe_bytes):
    ident = identify(write(tmp_path, "app.exe", pe_bytes(subsystem=3)))
    assert ident.kind is FileKind.PE and not ident.driver_like


def test_efi_image_counts_as_driver_like(tmp_path, pe_bytes):
    assert identify(write(tmp_path, "boot.efi", pe_bytes(subsystem=12))).driver_like


def test_start_marker_without_valid_headers(tmp_path):
    ident = identify(write(tmp_path, "fake.sys", b"MZ" + b"\x00" * 300))
    assert ident.kind is FileKind.PE_INVALID
    assert not ident.extension_mismatch   # .sys claiming PE is a *failed* PE, not a lie
    assert ident.pe is not None and not ident.pe.valid


# ---- extension disagreement ------------------------------------------------

def test_image_with_document_extension_is_flagged(tmp_path, pe_bytes):
    ident = identify(write(tmp_path, "notes.txt", pe_bytes(subsystem=1)))
    assert ident.kind is FileKind.PE and ident.extension_mismatch
    assert "PE content with extension .txt" in ident.notes


def test_image_with_no_extension_is_noted_not_flagged(tmp_path, pe_bytes):
    ident = identify(write(tmp_path, "payload", pe_bytes(subsystem=1)))
    assert ident.kind is FileKind.PE
    assert not ident.extension_mismatch
    assert any("without a PE extension" in n for n in ident.notes)


def test_archive_named_as_driver_is_flagged(tmp_path):
    ident = identify(write(tmp_path, "driver.sys", zip_blob()))
    assert ident.kind is FileKind.ZIP and ident.extension_mismatch
    assert "suggests pe" in ident.notes[0]


def test_mui_resource_image_is_not_flagged(tmp_path, pe_bytes):
    assert not identify(write(tmp_path, "x.mui", pe_bytes(subsystem=2, dll=True))).extension_mismatch


# ---- other content ----------------------------------------------------------

def test_empty_file(tmp_path):
    ident = identify(write(tmp_path, "nothing.sys", b""))
    assert ident.kind is FileKind.EMPTY and ident.size == 0


def test_setup_information_file(tmp_path):
    inf = b"[Version]\r\nSignature=\"$WINDOWS NT$\"\r\nClass=System\r\n"
    assert identify(write(tmp_path, "oem.inf", inf)).kind is FileKind.INF


def test_catalog_file(tmp_path):
    der = b"\x30\x82\x01\x00" + b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02" + b"\x00" * 40
    assert identify(write(tmp_path, "oem.cat", der)).kind is FileKind.CAT


def test_plain_text(tmp_path):
    assert identify(write(tmp_path, "readme.txt", b"just words\n" * 20)).kind is FileKind.TEXT


def test_random_bytes_are_unknown(tmp_path):
    ident = identify(write(tmp_path, "blob.dat", os.urandom(4096)))
    assert ident.kind is FileKind.UNKNOWN and not ident.is_container
