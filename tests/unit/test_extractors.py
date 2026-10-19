"""Each extraction plugin on its own: 7-Zip, stdlib fallback, PE carver.

Covers the failure modes the engine depends on: refusal to handle a format,
password-protected and corrupt archives, size and ratio caps, and path
traversal. No fixture is checked in; all inputs are built here.
"""
from __future__ import annotations

import io
import os
import subprocess
import zipfile
from pathlib import Path

import pytest

from guardian.config import SafetyLimits
from guardian.extraction import (ExtractionBudget, LimitExceeded, PECarver,
                                 SevenZipExtractor, StdlibExtractor, find_embedded_pes)
from guardian.identification import identify

SEVENZIP = SevenZipExtractor()
needs_7z = pytest.mark.skipif(not SEVENZIP.available, reason="7-Zip not installed")


def budget(cfg, input_bytes: int = 1024) -> ExtractionBudget:
    return ExtractionBudget(cfg.limits, input_bytes)


def make_zip(path: Path, members: dict, compression=zipfile.ZIP_DEFLATED) -> Path:
    with zipfile.ZipFile(path, "w", compression) as z:
        for name, data in members.items():
            z.writestr(name, data)
    return path


def run(ex, src: Path, out: Path, cfg):
    return ex.extract(src, identify(src), out, budget(cfg, src.stat().st_size))


# ---- stdlib fallback -------------------------------------------------------

def test_stdlib_extracts_zip_members(tmp_path, cfg, pe_bytes):
    src = make_zip(tmp_path / "p.zip", {"x64/hw.sys": pe_bytes(1), "readme.txt": b"hi"})
    res = run(StdlibExtractor(), src, tmp_path / "out", cfg)
    assert res.ok and len(res.members) == 2
    names = {m.member_path for m in res.members}
    assert names == {"x64/hw.sys", "readme.txt"}
    assert all(m.path.exists() for m in res.members)


def test_stdlib_streams_compressed_single_file(tmp_path, cfg):
    import gzip
    src = tmp_path / "payload.gz"
    src.write_bytes(gzip.compress(b"abc" * 1000))
    res = run(StdlibExtractor(), src, tmp_path / "out", cfg)
    assert res.ok and len(res.members) == 1
    assert res.members[0].path.read_bytes() == b"abc" * 1000


def test_stdlib_refuses_password_protected_zip(tmp_path, cfg):
    src = tmp_path / "locked.zip"
    with zipfile.ZipFile(src, "w") as z:
        z.writestr("secret.sys", b"data")
    # Set the encryption bit in both the local and the central header, since
    # zipfile reads member flags from the central directory.
    raw = bytearray(src.read_bytes())
    raw[6] |= 0x01
    raw[raw.find(b"PK\x01\x02") + 8] |= 0x01
    src.write_bytes(bytes(raw))
    res = run(StdlibExtractor(), src, tmp_path / "out", cfg)
    assert res.encrypted and not res.ok and not res.members


def test_stdlib_reports_corrupt_archive(tmp_path, cfg, pe_bytes):
    good = make_zip(tmp_path / "g.zip", {"a.sys": pe_bytes(1)}).read_bytes()
    src = tmp_path / "broken.zip"
    src.write_bytes(good[:40] + b"\xff" * 60)
    res = run(StdlibExtractor(), src, tmp_path / "out", cfg)
    assert not res.ok and res.errors and not res.members


def test_stdlib_rejects_traversal_member(tmp_path, cfg):
    src = make_zip(tmp_path / "evil.zip", {"../../escaped.sys": b"x"})
    res = run(StdlibExtractor(), src, tmp_path / "out", cfg)
    assert not res.ok and "unsafe member path" in res.errors[0]
    assert not (tmp_path / "escaped.sys").exists()


def test_stdlib_skips_links_in_tar(tmp_path, cfg):
    import tarfile
    src = tmp_path / "l.tar"
    with tarfile.open(src, "w") as t:
        data = b"hello"
        info = tarfile.TarInfo("real.txt")
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
        link = tarfile.TarInfo("link.txt")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        t.addfile(link)
    res = run(StdlibExtractor(), src, tmp_path / "out", cfg)
    assert [m.member_path for m in res.members] == ["real.txt"]
    assert any("link" in w for w in res.warnings)


def test_stdlib_enforces_per_file_size_cap(tmp_path, cfg):
    cfg.limits.max_extracted_file_bytes = 1024
    src = make_zip(tmp_path / "big.zip", {"big.bin": b"\x41" * 20000})
    with pytest.raises(LimitExceeded) as e:
        run(StdlibExtractor(), src, tmp_path / "out", cfg)
    assert e.value.limit == "max_extracted_file_bytes"
    assert e.value.scope == "container"


def test_stdlib_enforces_expansion_ratio(tmp_path, cfg):
    cfg.limits.max_expansion_ratio = 10
    src = make_zip(tmp_path / "bomb.zip", {"z.bin": b"\x00" * (80 * 1024 * 1024)})
    with pytest.raises(LimitExceeded) as e:
        run(StdlibExtractor(), src, tmp_path / "out", cfg)
    assert e.value.limit == "max_expansion_ratio"


def test_stdlib_declines_formats_it_does_not_own(tmp_path, pe_bytes):
    src = tmp_path / "hw.sys"
    src.write_bytes(pe_bytes(1))
    assert not StdlibExtractor().can_handle(src, identify(src))


# ---- 7-Zip --------------------------------------------------------------------

@needs_7z
def test_sevenzip_extracts_nested_archive(tmp_path, cfg, pe_bytes):
    inner = tmp_path / "inner.zip"
    make_zip(inner, {"hw.sys": pe_bytes(1)})
    src = make_zip(tmp_path / "outer.zip", {"pkg/inner.zip": inner.read_bytes()})
    res = run(SEVENZIP, src, tmp_path / "out", cfg)
    assert res.ok and res.tool_exit_code == 0
    assert [m.member_path for m in res.members] == ["pkg/inner.zip"]
    assert res.method.startswith("7z") and "type=zip" in res.method


@needs_7z
def test_sevenzip_reports_encrypted_archive(tmp_path, cfg):
    src = tmp_path / "locked.7z"
    (tmp_path / "x.txt").write_text("data")
    subprocess.run([SEVENZIP.exe, "a", "-t7z", "-pSecret", "-mhe=on", str(src),
                    str(tmp_path / "x.txt")], capture_output=True, stdin=subprocess.DEVNULL)
    if not src.exists():
        pytest.skip("could not build encrypted fixture")
    res = run(SEVENZIP, src, tmp_path / "out", cfg)
    assert res.encrypted and not res.ok
    assert not res.members           # never prompts, never hangs


@needs_7z
def test_sevenzip_recovers_what_it_can_from_a_corrupt_archive(tmp_path, cfg, pe_bytes):
    """Damaged data is salvaged where possible, but the damage is reported."""
    good = make_zip(tmp_path / "g.zip", {"a.sys": pe_bytes(1)}).read_bytes()
    src = tmp_path / "broken.zip"
    # Seeded, not os.urandom: some random tails made 7-Zip fail to open the
    # archive at all instead of salvaging, which made this test flaky.
    import random
    src.write_bytes(good[:30] + random.Random(1234).randbytes(80))
    res = run(SEVENZIP, src, tmp_path / "out", cfg)
    assert res.errors and res.partial
    assert res.tool_exit_code not in (0, None)


@needs_7z
def test_sevenzip_reports_unopenable_archive(tmp_path, cfg):
    src = tmp_path / "garbage.7z"
    src.write_bytes(b"7z\xbc\xaf\x27\x1c" + os.urandom(2048))
    res = run(SEVENZIP, src, tmp_path / "out", cfg)
    assert not res.ok and not res.members


@needs_7z
def test_sevenzip_rejects_traversal_member(tmp_path, cfg):
    src = make_zip(tmp_path / "evil.zip", {"../../escaped.sys": b"x"})
    res = run(SEVENZIP, src, tmp_path / "out", cfg)
    assert not res.ok and "unsafe member path" in res.errors[0]
    assert not (tmp_path / "escaped.sys").exists()


@needs_7z
def test_sevenzip_does_not_treat_a_driver_as_an_archive(tmp_path, pe_bytes):
    """Opening an ordinary PE as an archive yields its sections: noise."""
    src = tmp_path / "hw.sys"
    src.write_bytes(pe_bytes(1))
    assert not SEVENZIP.can_handle(src, identify(src))


@needs_7z
def test_sevenzip_declines_a_plain_executable(tmp_path, cfg, pe_bytes):
    """A large user-mode PE is probed, but must be reported unsupported,
    not unpacked into its own PE sections."""
    src = tmp_path / "app.exe"
    src.write_bytes(pe_bytes(3) + b"\x00" * (2 * 1024 * 1024))
    ident = identify(src)
    assert SEVENZIP.can_handle(src, ident)
    res = SEVENZIP.extract(src, ident, tmp_path / "out", budget(cfg, src.stat().st_size))
    assert res.unsupported and not res.members


def test_sevenzip_unavailable_is_handled(tmp_path):
    """A configured path that does not exist: the plugin declines every input
    rather than reporting a successful extraction."""
    ex = SevenZipExtractor(exe=str(tmp_path / "nonexistent" / "7z.exe"))
    src = make_zip(tmp_path / "p.zip", {"a.txt": b"x"})
    assert not ex.available
    assert not ex.can_handle(src, identify(src))


# ---- PE carver ------------------------------------------------------------------

def test_carver_finds_image_at_offset(tmp_path, cfg, pe_bytes):
    host, payload = pe_bytes(3), pe_bytes(1)
    src = tmp_path / "setup.exe"
    src.write_bytes(host + b"\xcc" * 0x111 + payload + b"tail")
    res = run(PECarver(), src, tmp_path / "out", cfg)
    assert len(res.members) == 1
    m = res.members[0]
    assert m.source_offset == len(host) + 0x111
    assert m.path.read_bytes() == payload
    assert "validated" in res.method


def test_carver_finds_several_images(tmp_path, cfg, pe_bytes):
    src = tmp_path / "bundle.bin"
    src.write_bytes(b"\x00" * 64 + pe_bytes(1) + b"\x00" * 32 + pe_bytes(3, dll=True))
    res = run(PECarver(), src, tmp_path / "out", cfg)
    assert len(res.members) == 2


def test_carver_ignores_marker_noise(tmp_path, cfg):
    src = tmp_path / "noise.bin"
    src.write_bytes(os.urandom(2048) + b"MZ" * 600 + os.urandom(2048))
    res = run(PECarver(), src, tmp_path / "out", cfg)
    assert res.ok and not res.members


def test_carver_does_not_renest_the_host_image(tmp_path, cfg, pe_bytes):
    """The image at offset 0 is the artifact itself, not a child of it."""
    src = tmp_path / "hw.sys"
    src.write_bytes(pe_bytes(1))
    found, _ = find_embedded_pes(src, 64)
    assert found == []


def test_carver_respects_candidate_cap(tmp_path, cfg, pe_bytes):
    cfg.limits.max_carve_candidates = 2
    src = tmp_path / "many.bin"
    src.write_bytes(b"\x00" * 16 + b"".join(pe_bytes(1) for _ in range(5)))
    res = run(PECarver(), src, tmp_path / "out", cfg)
    assert len(res.members) == 2 and res.partial
    assert any("limit" in w for w in res.warnings)


def test_carver_flags_truncated_image(tmp_path, cfg, pe_bytes):
    # Large enough that the surviving part still clears the minimum carve size.
    payload = pe_bytes(1, payload=b"x" * 3000)
    src = tmp_path / "cut.bin"
    src.write_bytes(b"\x00" * 64 + payload[:len(payload) - 0x180])
    res = run(PECarver(), src, tmp_path / "out", cfg)
    assert len(res.members) == 1
    assert any("truncated" in w for w in res.warnings)


def test_carver_skips_tiny_inputs(tmp_path, pe_bytes):
    src = tmp_path / "small.bin"
    src.write_bytes(b"MZ" + b"\x00" * 100)
    assert not PECarver().can_handle(src, identify(src))
