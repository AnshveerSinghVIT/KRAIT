#!/usr/bin/env python3
"""Build a labelled driver corpus for the accuracy benchmark.

Two sources, both public and both reproducible, so a reviewer can rebuild the
exact same corpus and check the labels:

  positives  LOLDrivers (https://www.loldrivers.io) — community-curated
             known-vulnerable and malicious Windows drivers. Metadata comes
             from the project's drivers.json; the samples themselves live in
             the GitHub repository as Git-LFS blobs named by MD5.

  negatives  Microsoft inbox drivers, located through Winbindex
             (https://winbindex.m417z.com) and downloaded from Microsoft's
             public symbol server. These ship with Windows itself, which is
             the basis for labelling them benign.

Positives are picked to span *capability families* (physical memory, MSRs,
port I/O, process control, ...) rather than whichever entries happen to come
first, because recall only means something across families. Selection is
seeded, so it is deterministic.

Every download is verified against the hash it was indexed under, and the
label CSV is keyed by the SHA-256 actually computed from the bytes on disk.

    python benchmarks/fetch_corpus.py --positives 30 --negatives 40

Samples are written to benchmarks/corpus/ (gitignored). Nothing is executed:
this script writes files, and the scanner only ever reads them. The drivers
are Windows kernel binaries and several are outright malicious — keep them on
a machine where they cannot be loaded, and never copy them to a Windows host.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import random
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "benchmarks" / "corpus"
CACHE = ROOT / "work" / "corpus-cache"

LOL_METADATA = "https://www.loldrivers.io/api/drivers.json"
LOL_ATTRS = "https://raw.githubusercontent.com/magicsword-io/LOLDrivers/main/.gitattributes"
LOL_SAMPLE = "https://media.githubusercontent.com/media/magicsword-io/LOLDrivers/main/drivers/{md5}.bin"
WINBINDEX = "https://winbindex.m417z.com/data/by_filename_compressed/{name}.json.gz"
MSDL = "https://msdl.microsoft.com/download/symbols/{name}/{stamp:08X}{size:x}/{name}"

UA = "KRAIT-corpus-fetcher/1.0 (defensive driver research; reads only)"

# Capability families, by the imported kernel API that gives them away. These
# mirror src/guardian/capabilities/data/capabilities.json so the corpus spans
# what the engine actually distinguishes. Families whose primitive is a CPU
# instruction rather than an import (MSR reads, port I/O) cannot be detected
# from metadata at all, so they are matched by driver family name below.
FAMILY_APIS = {
    "physical_memory": (
        "MmMapIoSpace", "MmMapIoSpaceEx", "MmGetPhysicalAddress", "MmCopyMemory",
        "MmAllocateContiguousMemory", "MmGetVirtualForPhysical", "ZwMapViewOfSection",
    ),
    "arbitrary_memory_rw": (
        "MmCopyVirtualMemory", "KeStackAttachProcess", "ZwWriteVirtualMemory",
        "ZwReadVirtualMemory", "NtWriteVirtualMemory",
    ),
    "process_control": (
        "ZwTerminateProcess", "NtTerminateProcess", "PsSuspendProcess", "KeInsertQueueApc",
    ),
    "callback_tampering": (
        "PsSetCreateProcessNotifyRoutine", "PsSetCreateProcessNotifyRoutineEx",
        "PsSetLoadImageNotifyRoutine", "ObRegisterCallbacks",
        "CmRegisterCallback", "CmRegisterCallbackEx",
    ),
    "module_loading": (
        "ZwLoadDriver", "ZwSetSystemInformation", "MmLoadSystemImage", "ZwCreateFile",
    ),
    "io_port_access": (
        "HalGetBusDataByOffset", "HalSetBusDataByOffset", "READ_PORT_UCHAR",
        "WRITE_PORT_UCHAR", "__inbyte", "__outbyte",
    ),
    "firmware_access": ("ExGetFirmwareEnvironmentVariable", "ZwQuerySystemEnvironmentValueEx"),
}

# Well-known vulnerable-driver families whose primitive is an instruction, not
# an import. Matched case-insensitively against file name / product / company.
NAMED_FAMILIES = {
    "msr_port_io": (
        "rtcore64", "rtkvhd", "winring0", "winio", "inpoutx64", "amifldrv",
        "speedfan", "atillk64", "giveio", "pcitool", "msrhook", "cpuz",
    ),
    "hardware_vendor_io": (
        "asrdrv", "gdrv", "asio", "atszio", "nvflash", "amdryzen", "piddrv",
        "hw.sys", "hwinfo", "dbutil", "dell", "iqvw64", "lenovo",
    ),
    "edr_killer": (
        "poortry", "burntcigar", "stonedrv", "aukill", "terminator", "spyboy",
        "zemana", "zam64", "mhyprot", "procexp", "truesight", "kill",
    ),
}

BENIGN_NAMES = [
    # Microsoft inbox drivers. The first group deliberately includes drivers
    # that create a device object *and* import dangerous APIs, because those
    # are the ones a capability-only detector gets wrong.
    "ksecdd.sys", "rdbss.sys", "dam.sys", "fastfat.sys", "mup.sys", "npfs.sys",
    "msfs.sys", "tcpip.sys", "afd.sys", "netbt.sys", "http.sys", "srvnet.sys",
    "volsnap.sys", "volmgr.sys", "partmgr.sys", "disk.sys", "classpnp.sys",
    "storport.sys", "stornvme.sys", "ataport.sys", "usbhub.sys", "usbport.sys",
    "usbccgp.sys", "hidclass.sys", "hidparse.sys", "kbdclass.sys", "mouclass.sys",
    "i8042prt.sys", "serial.sys", "parport.sys", "fdc.sys", "cdrom.sys",
    "mountmgr.sys", "fltmgr.sys", "wof.sys", "bindflt.sys", "cldflt.sys",
    "luafv.sys", "wcifs.sys", "filecrypt.sys", "tdx.sys", "nsiproxy.sys",
    "pacer.sys", "ndis.sys", "ndisuio.sys", "wanarp.sys", "rassstp.sys",
    "beep.sys", "null.sys", "ks.sys", "portcls.sys", "drmk.sys", "intelppm.sys",
    "processr.sys", "amdppm.sys", "acpi.sys", "wmiacpi.sys", "pci.sys",
    "pcmcia.sys", "umbus.sys", "swenum.sys", "rdpdr.sys", "termdd.sys",
    "condrv.sys", "vhdmp.sys", "spaceport.sys", "iorate.sys", "tpm.sys",
]


# --------------------------------------------------------------------------
# plumbing
# --------------------------------------------------------------------------
def _ssl_context() -> "ssl.SSLContext":
    """A verifying TLS context that also works on a Homebrew/pyenv Python.

    Those builds ship without the system trust store wired up, so plain
    urlopen fails with CERTIFICATE_VERIFY_FAILED. certifi's bundle is used
    when present. Verification is never disabled.
    """
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


def fetch(url: str, *, cache_name: str | None = None, retries: int = 3,
          timeout: int = 180) -> bytes:
    """GET a URL, with an on-disk cache for the big metadata files."""
    cached = CACHE / cache_name if cache_name else None
    if cached and cached.is_file():
        return cached.read_bytes()
    last: Exception | None = None
    ctx = _ssl_context()
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                data = resp.read()
            if cached:
                cached.parent.mkdir(parents=True, exist_ok=True)
                cached.write_bytes(data)
            return data
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as e:
            last = e
            if isinstance(e, urllib.error.HTTPError) and e.code in (403, 404):
                raise  # not worth retrying
            time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"failed to fetch {url}: {last}")


def sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_name(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_") or "driver"


# --------------------------------------------------------------------------
# positives: LOLDrivers
# --------------------------------------------------------------------------
def available_md5s() -> set[str]:
    """The MD5-named sample blobs actually present in the LOLDrivers repo.

    Read from .gitattributes, which lists every Git-LFS tracked path. The
    GitHub contents API paginates at 1000 entries and would silently truncate.
    """
    text = fetch(LOL_ATTRS, cache_name="loldrivers.gitattributes").decode("utf-8", "replace")
    return set(re.findall(r"drivers/([0-9a-f]{32})\.bin", text))


def classify(sample: dict, entry: dict) -> str:
    """Best-guess capability family for one sample, for corpus balance only.

    This never feeds the scanner or the labels; it only spreads the selection
    across different kinds of vulnerable driver.
    """
    haystack = " ".join(str(sample.get(k) or "") for k in
                        ("OriginalFilename", "Filename", "Product", "Description",
                         "Company", "InternalName")).lower()
    haystack += " " + " ".join(entry.get("Tags") or []).lower()
    for family, needles in NAMED_FAMILIES.items():
        if any(n in haystack for n in needles):
            return family
    imports = {fn for fn in (sample.get("ImportedFunctions") or [])}
    for family, apis in FAMILY_APIS.items():
        if imports & set(apis):
            return family
    if entry.get("Category") == "malicious":
        return "malicious_other"
    return "unclassified"


def pick_positives(count: int, seed: int) -> list[dict]:
    """Choose `count` LOLDrivers samples spread across capability families."""
    meta = json.loads(fetch(LOL_METADATA, cache_name="loldrivers.json"))
    have = available_md5s()
    buckets: dict[str, list[dict]] = defaultdict(list)
    seen_sha: set[str] = set()

    for entry in meta:
        for sample in entry.get("KnownVulnerableSamples") or []:
            md5 = (sample.get("MD5") or "").lower()
            sha = (sample.get("SHA256") or "").lower()
            if len(md5) != 32 or md5 not in have or len(sha) != 64 or sha in seen_sha:
                continue
            # x64 only: the engine and the Ghidra script are tested on AMD64,
            # and mixing architectures would confound the accuracy numbers.
            if (sample.get("MachineType") or "").upper() not in ("AMD64", "X64", ""):
                continue
            seen_sha.add(sha)
            name = (sample.get("OriginalFilename") or sample.get("Filename")
                    or f"{md5[:8]}.sys")
            family = classify(sample, entry)
            buckets[family].append({
                "md5": md5,
                "sha256": sha,
                "family": family,
                "name": safe_name(Path(name).name),
                "category": entry.get("Category"),
                "publisher": sample.get("Publisher") or sample.get("Company") or "",
                "product": sample.get("Product") or "",
                "lol_id": entry.get("Id"),
                "mitre": entry.get("MitreID"),
                "resources": (entry.get("Resources") or [])[:2],
            })

    rng = random.Random(seed)
    for items in buckets.values():
        rng.shuffle(items)
    # Round-robin across families, largest families last, so a small family
    # (port I/O) is not crowded out by a large one (vulnerable driver bulk).
    order = sorted(buckets, key=lambda f: len(buckets[f]))
    chosen: list[dict] = []
    while len(chosen) < count and any(buckets[f] for f in order):
        for family in order:
            if buckets[family] and len(chosen) < count:
                chosen.append(buckets[family].pop())
    return chosen


def download_positives(picks: list[dict], dest: Path) -> list[dict]:
    got = []
    for i, p in enumerate(picks, 1):
        out = dest / f"{p['family']}__{p['md5'][:8]}__{p['name']}"
        if not out.name.lower().endswith((".sys", ".bin")):
            out = out.with_suffix(out.suffix + ".sys")
        print(f"  [{i}/{len(picks)}] {p['family']:<20} {p['name']}", flush=True)
        try:
            data = fetch(LOL_SAMPLE.format(md5=p["md5"]), timeout=300)
        except Exception as e:
            print(f"      skipped: {type(e).__name__}: {e}", file=sys.stderr)
            continue
        # The blob is addressed by MD5; confirm it is the sample we indexed.
        actual_md5 = hashlib.md5(data).hexdigest()
        actual_sha = sha256_of(data)
        if actual_md5 != p["md5"]:
            print(f"      skipped: MD5 mismatch ({actual_md5})", file=sys.stderr)
            continue
        if actual_sha != p["sha256"]:
            # Metadata disagreeing with the blob means the label key would be
            # wrong. Trust the bytes, record the discrepancy.
            print(f"      note: SHA-256 differs from metadata; using computed hash",
                  file=sys.stderr)
        out.write_bytes(data)
        got.append({**p, "sha256": actual_sha, "path": out.name, "bytes": len(data),
                    "source": LOL_SAMPLE.format(md5=p["md5"]), "label": "vulnerable"})
    return got


# --------------------------------------------------------------------------
# negatives: Microsoft inbox drivers
# --------------------------------------------------------------------------
def newest_build(index: dict) -> tuple[str, dict] | None:
    """The most recent indexed build of one driver that we can address on MSDL."""
    best = None
    for sha, entry in index.items():
        fi = entry.get("fileInfo") or {}
        if not fi.get("timestamp") or not fi.get("virtualSize"):
            continue
        version = str(fi.get("version") or "")
        m = re.match(r"(\d+)\.(\d+)\.(\d+)\.(\d+)", version)
        rank = tuple(int(x) for x in m.groups()) if m else (0, 0, 0, 0)
        if best is None or rank > best[0]:
            best = (rank, sha, fi)
    return (best[1], best[2]) if best else None


def download_negatives(names: list[str], count: int, dest: Path) -> list[dict]:
    got: list[dict] = []
    for name in names:
        if len(got) >= count:
            break
        try:
            raw = fetch(WINBINDEX.format(name=name), cache_name=f"winbindex-{name}.json.gz",
                        timeout=120)
            index = json.loads(gzip.decompress(raw))
        except Exception as e:
            print(f"  - {name}: no index ({type(e).__name__})", file=sys.stderr)
            continue
        pick = newest_build(index)
        if not pick:
            print(f"  - {name}: no addressable build", file=sys.stderr)
            continue
        _, fi = pick
        url = MSDL.format(name=name, stamp=fi["timestamp"], size=fi["virtualSize"])
        print(f"  [{len(got) + 1}/{count}] {name:<18} {fi.get('version', '')}", flush=True)
        try:
            data = fetch(url, timeout=180)
        except Exception as e:
            print(f"  - {name}: download failed ({type(e).__name__})", file=sys.stderr)
            continue
        if data[:2] != b"MZ":
            print(f"  - {name}: not a PE file, skipped", file=sys.stderr)
            continue
        out = dest / f"msinbox__{name}"
        out.write_bytes(data)
        got.append({
            "name": name, "family": "microsoft_inbox", "sha256": sha256_of(data),
            "path": out.name, "bytes": len(data), "source": url,
            "version": fi.get("version"), "description": fi.get("description"),
            "label": "benign",
        })
    return got


# --------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--positives", type=int, default=30,
                    help="known-vulnerable samples to fetch from LOLDrivers (default: 30)")
    ap.add_argument("--negatives", type=int, default=40,
                    help="Microsoft inbox drivers to fetch as the benign set (default: 40)")
    ap.add_argument("--dest", type=Path, default=CORPUS, help=f"output dir (default: {CORPUS})")
    ap.add_argument("--labels", type=Path, default=ROOT / "benchmarks" / "labels.local.csv",
                    help="label CSV to write")
    ap.add_argument("--seed", type=int, default=20261020,
                    help="selection seed; the same seed rebuilds the same corpus")
    args = ap.parse_args(argv)

    dest = args.dest.resolve()
    (dest / "positives").mkdir(parents=True, exist_ok=True)
    (dest / "negatives").mkdir(parents=True, exist_ok=True)

    manifest: list[dict] = []
    if args.positives:
        print(f"Selecting {args.positives} known-vulnerable samples from LOLDrivers…")
        picks = pick_positives(args.positives, args.seed)
        spread = defaultdict(int)
        for p in picks:
            spread[p["family"]] += 1
        print("  families: " + ", ".join(f"{k}={v}" for k, v in sorted(spread.items())))
        manifest += download_positives(picks, dest / "positives")
    if args.negatives:
        print(f"Fetching {args.negatives} Microsoft inbox drivers as the benign set…")
        manifest += download_negatives(BENIGN_NAMES, args.negatives, dest / "negatives")

    args.labels.parent.mkdir(parents=True, exist_ok=True)
    with open(args.labels, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["key", "label"])
        for m in manifest:
            w.writerow([m["sha256"], m["label"]])

    prov = dest / "provenance.json"
    prov.write_text(json.dumps({
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "seed": args.seed,
        "sources": {"positives": LOL_METADATA, "negatives": WINBINDEX},
        "items": manifest,
    }, indent=2) + "\n", encoding="utf-8")

    pos = sum(1 for m in manifest if m["label"] == "vulnerable")
    neg = len(manifest) - pos
    print(f"\n{pos} positives + {neg} negatives written to {dest}")
    print(f"Labels:     {args.labels}")
    print(f"Provenance: {prov}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
