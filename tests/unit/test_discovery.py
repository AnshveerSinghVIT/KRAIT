"""Discovery-engine acceptance tests (synthetic, harmless fixtures only)."""
from __future__ import annotations

import io
import os
import zipfile
from pathlib import Path

import pytest

from guardian.discovery import DiscoveryEngine
from guardian.extraction import StdlibExtractor, PECarver, SevenZipExtractor


def _zip_bytes(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _run(store, tmp_path, target, extractors=None, job="j"):
    jid = store.create_job(str(target), Path(target).name, "fast", {})
    eng = DiscoveryEngine(store, jid, extractors=extractors)
    stats = eng.run(target)
    return jid, stats, store.artifacts_for_job(jid)


def test_single_valid_pe(store, tmp_path, pe_bytes):
    p = tmp_path / "sample.sys"
    p.write_bytes(pe_bytes(subsystem=1))
    _, stats, arts = _run(store, tmp_path, p)
    assert stats.discovered == 1 and stats.drivers == 1
    a = arts[0]
    assert a["kind"] == "pe" and a["relevance"] == "driver"
    assert a["parent_id"] is None and a["depth"] == 0
    assert len(a["sha256"]) == 64


def test_extensionless_pe_is_found_by_content(store, tmp_path, pe_bytes):
    p = tmp_path / "payload"
    p.write_bytes(pe_bytes(subsystem=1))
    _, stats, arts = _run(store, tmp_path, p)
    assert arts[0]["relevance"] == "driver"
    assert "extension does not indicate a driver" in arts[0]["reason"]


def test_misleading_extension_flagged(store, tmp_path, pe_bytes):
    p = tmp_path / "readme.txt"
    p.write_bytes(pe_bytes(subsystem=1))
    _, stats, arts = _run(store, tmp_path, p)
    assert arts[0]["kind"] == "pe" and arts[0]["extension_mismatch"] == 1
    assert stats.extension_mismatches == 1


def test_user_mode_pe_not_a_driver(store, tmp_path, pe_bytes):
    p = tmp_path / "tool.exe"
    p.write_bytes(pe_bytes(subsystem=3))
    _, stats, arts = _run(store, tmp_path, p, extractors=[StdlibExtractor(), PECarver()])
    assert arts[0]["relevance"] == "pe" and stats.drivers == 0


def test_nested_archive_provenance(store, tmp_path, pe_bytes):
    inner = _zip_bytes({"drivers/x64/hw.sys": pe_bytes(1), "readme.txt": b"hello"})
    outer = _zip_bytes({"package/inner.zip": inner})
    p = tmp_path / "installer.zip"
    p.write_bytes(outer)
    _, stats, arts = _run(store, tmp_path, p, extractors=[StdlibExtractor(), PECarver()])
    drv = [a for a in arts if a["relevance"] == "driver"]
    assert len(drv) == 1 and drv[0]["depth"] == 2
    chain = store.parent_chain(drv[0]["id"])
    assert [c["name"] for c in chain] == ["installer.zip", "inner.zip", "hw.sys"]
    assert chain[-1]["member_path"] == "drivers/x64/hw.sys"
    assert stats.max_depth == 2


@pytest.mark.skipif(not SevenZipExtractor().available, reason="7-Zip not installed")
def test_nested_archive_via_7zip(store, tmp_path, pe_bytes):
    inner = _zip_bytes({"hw.sys": pe_bytes(1)})
    p = tmp_path / "pkg.zip"
    p.write_bytes(_zip_bytes({"inner.zip": inner}))
    _, stats, arts = _run(store, tmp_path, p)  # default extractors: 7z first
    drv = [a for a in arts if a["relevance"] == "driver"]
    assert len(drv) == 1 and drv[0]["method"].startswith("7z")


def test_duplicate_content_keeps_both_origins(store, tmp_path, pe_bytes):
    d = tmp_path / "in"
    (d / "a").mkdir(parents=True)
    (d / "b").mkdir()
    drv = pe_bytes(1)
    (d / "a" / "one.sys").write_bytes(drv)
    (d / "b" / "renamed.bin").write_bytes(drv)
    _, stats, arts = _run(store, tmp_path, d, extractors=[StdlibExtractor()])
    files = [a for a in arts if a["kind"] == "pe"]
    assert len(files) == 2 and stats.unique == 1 and stats.duplicates == 1
    dup = [a for a in files if a["duplicate_of"]][0]
    orig = [a for a in files if not a["duplicate_of"]][0]
    assert dup["duplicate_of"] == orig["id"] and dup["sha256"] == orig["sha256"]
    assert len(store.origins_of(orig["sha256"])) == 2


def test_malformed_and_unsupported_inputs(store, tmp_path):
    d = tmp_path / "in"
    d.mkdir()
    (d / "fake.sys").write_bytes(b"MZ" + b"\x00" * 200)            # MZ but no PE header
    (d / "blob.dat").write_bytes(os.urandom(4096))
    (d / "empty.sys").write_bytes(b"")
    _, stats, arts = _run(store, tmp_path, d, extractors=[StdlibExtractor(), PECarver()])
    by_name = {a["name"]: a for a in arts}
    assert by_name["fake.sys"]["kind"] == "pe_invalid"
    assert by_name["fake.sys"]["relevance"] == "skipped"
    assert by_name["blob.dat"]["relevance"] == "skipped"
    assert by_name["empty.sys"]["kind"] == "empty"
    assert stats.drivers == 0


def test_corrupt_archive_does_not_abort_siblings(store, tmp_path, pe_bytes):
    d = tmp_path / "in"
    d.mkdir()
    good = _zip_bytes({"ok.sys": pe_bytes(1)})
    (d / "broken.zip").write_bytes(good[:40] + b"\xff" * 60)          # truncated/corrupt
    (d / "good.zip").write_bytes(good)
    _, stats, arts = _run(store, tmp_path, d, extractors=[StdlibExtractor()])
    by_name = {a["name"]: a for a in arts}
    assert by_name["broken.zip"]["status"] == "extract_failed"
    assert by_name["broken.zip"]["error"]
    assert "ok.sys" in by_name and by_name["ok.sys"]["relevance"] == "driver"
    assert stats.extraction_errors >= 1


def test_path_traversal_member_rejected(store, tmp_path, pe_bytes, cfg):
    p = tmp_path / "evil.zip"
    p.write_bytes(_zip_bytes({"../../escape.sys": pe_bytes(1)}))
    _, stats, arts = _run(store, tmp_path, p, extractors=[StdlibExtractor()])
    assert not (tmp_path / "escape.sys").exists()
    assert not (cfg.work_dir / "escape.sys").exists()
    root = [a for a in arts if a["name"] == "evil.zip"][0]
    assert root["status"] == "extract_failed" and "unsafe member path" in root["error"]
    assert stats.drivers == 0


def test_artifact_limit_stops_gracefully(store, tmp_path, pe_bytes, cfg):
    cfg.limits.max_artifacts = 3
    members = {f"f{i}.txt": f"file {i}".encode() for i in range(10)}
    p = tmp_path / "many.zip"
    p.write_bytes(_zip_bytes(members))
    _, stats, arts = _run(store, tmp_path, p, extractors=[StdlibExtractor()])
    assert stats.limit_hit == "max_artifacts"
    assert stats.job_limit_hit == "max_artifacts"          # job-wide budget stops discovery
    assert stats.discovered <= 4


def test_expansion_ratio_bomb_rejected(store, tmp_path, cfg):
    cfg.limits.max_expansion_ratio = 50
    big = b"\x00" * (80 * 1024 * 1024)                                 # compresses ~1000x
    p = tmp_path / "bomb.zip"
    p.write_bytes(_zip_bytes({"zeros.bin": big}))
    _, stats, arts = _run(store, tmp_path, p, extractors=[StdlibExtractor()])
    assert stats.limit_hit == "max_expansion_ratio"
    assert stats.job_limit_hit is None                     # only the bomb is skipped
    assert stats.bytes_extracted == 0
    assert [a for a in arts if a["name"] == "bomb.zip"][0]["status"] == "skipped_limit"


def test_bomb_does_not_stop_sibling_containers(store, tmp_path, pe_bytes, cfg):
    cfg.limits.max_expansion_ratio = 50
    d = tmp_path / "in"
    d.mkdir()
    (d / "a_bomb.zip").write_bytes(_zip_bytes({"zeros.bin": b"\x00" * (80 * 1024 * 1024)}))
    (d / "b_good.zip").write_bytes(_zip_bytes({"hw.sys": pe_bytes(1)}))
    _, stats, arts = _run(store, tmp_path, d, extractors=[StdlibExtractor()])
    assert stats.limits_hit == ["max_expansion_ratio"]
    assert stats.drivers == 1 and any(a["name"] == "hw.sys" for a in arts)


def test_depth_limit(store, tmp_path, pe_bytes, cfg):
    cfg.limits.max_recursion_depth = 1
    data = pe_bytes(1)
    for i in range(3):
        data = _zip_bytes({f"level{i}.bin": data})
    p = tmp_path / "deep.zip"
    p.write_bytes(data)
    _, stats, arts = _run(store, tmp_path, p, extractors=[StdlibExtractor()])
    assert stats.limit_hit == "max_recursion_depth"
    assert stats.drivers == 0


def test_embedded_pe_is_carved_with_offset(store, tmp_path, pe_bytes):
    host = pe_bytes(subsystem=3)                                       # user-mode "installer"
    embedded = pe_bytes(subsystem=1)
    pad = b"\xcc" * 0x333
    p = tmp_path / "setup.exe"
    p.write_bytes(host + pad + embedded + b"trailer")
    _, stats, arts = _run(store, tmp_path, p, extractors=[PECarver()])
    carved = [a for a in arts if a["relevance"] == "driver"]
    assert len(carved) == 1
    assert carved[0]["source_offset"] == len(host) + len(pad)
    assert "recovered by carving" in carved[0]["reason"]
    assert stats.carved == 1


def test_mz_noise_is_not_carved(store, tmp_path, pe_bytes):
    p = tmp_path / "noise.bin"
    p.write_bytes(os.urandom(2048) + b"MZ" * 500 + os.urandom(2048))
    _, stats, arts = _run(store, tmp_path, p, extractors=[PECarver()])
    assert stats.carved == 0 and len(arts) == 1
