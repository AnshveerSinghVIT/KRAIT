# Handoff: status, testing and remaining work

This document is for whoever picks up KRAIT next. It covers what works,
how it was verified, how far the results can be trusted, and what is left to
do, in priority order. Read [README.md](README.md) first for setup.

Last updated: 2026-10-19.

---

## 1. Current status

All planned components are built and working end to end:

| Component | State | Verified how |
| --- | --- | --- |
| Recursive discovery and extraction | done | unit tests; zip of drivers unpacked in UI test |
| Static capability engine | done | unit tests; 470 System32 drivers scanned |
| YARA layer (accepted / candidates) | done | unit tests; AsIO3 rule matches 1 of 470 drivers |
| Ghidra deep stage | done | real Ghidra 12.1.4 runs on 30 drivers |
| Deterministic verdict | done | unit tests + benchmark |
| LLM verdict (Gemini / Ollama) | done (Gemini live-tested; Ollama not) | live Gemini calls on 30 drivers |
| FastAPI backend + React UI | done | API tests; 15 automated browser checks in headless Edge |
| Benchmark harness | done | unit tests + two full corpus runs |

Test suite: **167 tests pass** (`python -m pytest -q`).

---

## 2. How to test it

### 2.1 Automated tests (run these first)

```powershell
.\.venv\Scripts\Activate.ps1
python -m pytest -q
```

- Unit tests need nothing extra.
- `tests/integration/test_ghidra_script_compiles.py` compiles the Ghidra Java
  script with `javac`. It is skipped if no JDK or Ghidra is installed. **Do not
  skip it if you edit `DriverPathEvidence.java`.** Ghidra reports a script that
  fails to compile as a runtime `ClassNotFoundException`, so a syntax error
  otherwise silently disables all deep analysis (this happened once; see §5).
- Tests use synthetic, inert PE files (`tests/conftest.py`), never real drivers.

### 2.2 End-to-end smoke test (about 2 minutes)

```powershell
guardian config                       # ghidra_available should be true
guardian scan C:\Windows\System32\drivers\fdc.sys --mode deep
```

Expected: completes and writes a report under `work\reports\`; the verdict is
not `vulnerable` (fdc is a Microsoft inbox driver).

### 2.3 Accuracy benchmark (the credibility test)

1. Put samples in `benchmarks/corpus/` (gitignored; never commit drivers).
2. Create `benchmarks/labels.local.csv` (gitignored), one row per driver:
   ```
   key,label
   <sha256 or file name>,vulnerable
   <sha256 or file name>,benign
   ```
   SHA-256 is preferred because file names collide across versions. See
   `benchmarks/labels.example.csv`.
3. Run:
   ```powershell
   guardian benchmark benchmarks/corpus --labels benchmarks/labels.local.csv --mode deep --output work/benchmarks/run1
   guardian --llm gemini benchmark benchmarks/corpus --labels benchmarks/labels.local.csv --mode deep --output work/benchmarks/run1-llm
   ```
4. Read the Markdown file it prints. It reports precision, recall, F1 and
   accuracy three ways, because *inconclusive* is an abstention rather than an
   answer:
   - **strict**: inconclusive counted as benign (an automated block gate)
   - **lenient**: inconclusive counted as vulnerable (a review queue)
   - **decided only**: inconclusive excluded (accuracy of committed calls)

   Misclassified drivers are marked ⚠ in the per-driver table.

Ghidra results are cached per driver, so the second (LLM) run is fast.

### 2.4 UI checklist (manual, about 5 minutes)

Run `guardian serve` and open http://127.0.0.1:8077.

1. Drag a `.sys` or `.zip` onto the drop zone and start a **Fast** scan. Progress
   should appear, then a driver table.
2. The scan list entry should show its outcome (for example "1 inconclusive · 1 driver").
3. Click a driver. The right-hand panel should show the verdict, findings and
   evidence. Long evidence lists should be collapsed with a "Show all" link.
4. Reload the page. The same scan and driver should still be open.
5. Press the browser Back button. The panel should close.
6. Narrow the window to phone width. Nothing should scroll sideways, and the
   panel should overlay the page.

---

## 3. Results so far, and how much to trust them

### 3.1 Numbers

Corpus: 30 drivers from one Windows 11 machine. **1 positive** (`AsIO3.sys`,
ASUS hardware-access driver v1.02.30, SHA-256 `a2a59a86…f9f9`, a family listed
on LOLDrivers) and **29 negatives** (Microsoft-signed inbox drivers, 20 of them
deliberately chosen because they create a device *and* import dangerous APIs).

| Run | Precision | Recall | Accuracy | Inconclusive |
| --- | ---: | ---: | ---: | ---: |
| Deep, deterministic verdict (strict) | 1.00 | 1.00 | 1.00 | 25 of 30 |
| Deep, + Gemini verdict (strict) | 1.00 | 1.00 | 1.00 | 22 of 30 |

`AsIO3.sys` was the only `vulnerable` verdict, with physical-memory mapping,
PCI-config access and a process-notify callback reachable from its dispatch
handlers with no access check found. The LLM cleared 3 more benign drivers
(bfs, KslD, fastfat) to `not_vulnerable`. 16 of the 30 LLM calls hit Gemini's
free-tier quota (HTTP 429) and fell back to the deterministic verdict, as
designed.

### 3.2 Why these numbers are NOT yet strong evidence

Treat the numbers above as a **smoke test**, not a validated accuracy figure:

1. **One positive.** Recall of 1.00 means 1 of 1. Nothing is known yet about
   recall across different vulnerable-driver families.
2. **Tuned on the test set.** After the first run produced 3 false positives
   (ksecdd, rdbss, dam), the capability catalog and the deterministic verdict
   rule were recalibrated and the *same* 30 drivers were re-run. The final
   precision is therefore optimistic. It must be re-measured on drivers that
   were not used for tuning.
3. **Labels are assumptions.** "Microsoft-signed inbox driver ⇒ benign" is
   reasonable but unproven for every driver.
4. **High abstention.** 22–25 of 30 were `inconclusive`. Precision is perfect
   partly because the tool commits rarely. The **lenient** row in the benchmark
   output shows the cost of that caution.
5. **One machine, one Windows build, x64 only.**

### 3.3 What makes the results checkable

- Every finding carries evidence with stable IDs (`imp-…` import, `str-…`
  string, `ghi-…` Ghidra path, `yar-…` YARA). Reports show them, so any verdict
  can be traced back to the bytes and call sites that produced it.
- LLM verdicts are validated: every cited ID must exist in the evidence bundle,
  and a `vulnerable` verdict must cite at least one. Otherwise the deterministic
  verdict is used and the reason is recorded in the report (`fallback_reason`).
- The LLM receives only the structured evidence bundle (hashes, API names,
  evidence IDs, call-site addresses), never the binary, and is told to treat
  the bundle as data, not instructions.
- Analysis results are cached under a key containing every relevant version
  (pipeline, engine, catalog, YARA rules fingerprint, verdict, Ghidra script,
  LLM model). Changing any of them invalidates old results instead of silently
  reusing them.
- Each report includes a **Limitations** section matching the scan mode.

---

## 4. Remaining work (priority order)

### P1: needed for credible results

1. **More positives.** Collect 20 or more known-vulnerable drivers across
   families (physical memory, MSR, port I/O, process termination) from
   [LOLDrivers](https://www.loldrivers.io/), with SHA-256 labels. Handle samples
   inside a VM. Windows Defender will quarantine many of them; the tool never
   loads them, but you should still not install them.
2. **Held-out evaluation.** Build a second benign set (for example 40 other
   System32 drivers, plus third-party drivers from a clean machine) that was
   **not** used for any tuning, and report results on it separately from the
   30-driver tuning set.
3. **Report it properly.** Per-family recall, false-positive rate on the
   held-out set, abstention rate, and the confusion matrix for each of strict,
   lenient and decided-only.

### P2: accuracy improvements

4. **Dispatch recovery coverage.** Ghidra recovered handlers for only 11 of 30
   drivers. KMDF/WDF drivers call through the `WdfFunctions` table, so their
   `WdfIoQueueCreate` registration is not seen as an import. Add WDF callback
   recovery to `ghidra_scripts/DriverPathEvidence.java`.
5. **Restrict handlers to user-reachable IRP slots.** The script currently
   treats every function pointer stored by device-setup code as a handler,
   including unload and completion routines. Classifying the store offset into
   `DriverObject->MajorFunction[i]` and keeping only CREATE, READ, WRITE,
   FILE_SYSTEM_CONTROL and DEVICE_CONTROL would cut false paths.
6. **Inline access checks.** Checks are recognised only by API name
   (ProbeForRead, SeSinglePrivilegeCheck, IoCreateDeviceSecure, …). Comparisons
   of `Irp->RequestorMode`, `IoGetRequestorProcess` and device SDDL set in the
   INF file are invisible, so `unprotected` can be wrong. Parsing INF
   `Security=` / `AddReg` entries is a cheap first step.
7. **Indirect calls.** Call-graph traversal does not follow function pointers
   or `_guard_dispatch_icall`, and stops at depth 6.
8. **Authoritative hash list.** `rules/accepted/` is intentionally empty.
   Review `rules/candidates/asus_asio3_identity.yar` and move it if justified,
   and consider importing the Microsoft vulnerable driver blocklist / LOLDrivers
   hashes as an accepted source.

### P3: engineering

9. **LLM robustness.** Add retry with backoff for HTTP 429, and measure
   verdict stability by running the same corpus twice and reporting agreement.
   The Ollama provider is implemented but has not been tested against a live
   model.
10. **CI.** Add a GitHub Actions workflow that runs `pytest` on push (Ghidra
    tests skip automatically when it is absent).
11. **UI.** No per-scan LLM toggle (the server's `--llm` setting applies), no
    job deletion, and **no authentication**. Keep `guardian serve` bound to
    127.0.0.1 and do not expose it on a network.
12. **Coverage.** 32-bit and ARM64 drivers are untested. Parallel Ghidra
    workers (`ghidra.workers` > 1) are untested.

---

## 5. Things that bit us (so they don't bite you)

- **Silent Ghidra failure.** A bad edit removed a method from
  `DriverPathEvidence.java`. Ghidra reported `ClassNotFoundException`, every
  deep scan quietly fell back to static analysis, and only the benchmark
  revealed it. The compile test in §2.1 now guards against this. If deep
  results look suspiciously "static", check the job's events and the `ghidra`
  stage error in the report.
- **Stale Ghidra script cache.** After editing the `.java` file, Ghidra may
  reuse an old compiled bundle. The runner clears
  `%APPDATA%\ghidra\<version>\osgi\compiled-bundles` once when the script
  changes. If you still see `ClassNotFoundException`, compile with `javac`
  first (as the test does) to see the real error.
- **Retired Gemini model.** `gemini-2.5-flash` returns HTTP 404 for new keys.
  The default is now `gemini-3.8-flash` (override with `GUARDIAN_GEMINI_MODEL`).
- **Never commit samples.** `.gitignore` blocks `*.sys`, `*.bin` and `*.cat`,
  and the `samples/`, `benchmarks/corpus/` and `work/` directories. Do not
  override it with `git add -f`.

---

## 6. Where to start in the code

| Task | Start here |
| --- | --- |
| Add or reweight a capability | `src/guardian/capabilities/data/capabilities.json` (bump `version`) |
| Change how verdicts are decided | `src/guardian/verdict/decide.py` (`deterministic_verdict`) |
| Change what the LLM sees or must output | `src/guardian/verdict/bundle.py`, `prompt.py`, `validator.py` |
| Improve dispatch / path recovery | `ghidra_scripts/DriverPathEvidence.java` (bump `GHIDRA_STAGE_VERSION` in `src/guardian/ghidra/runner.py`) |
| Add a YARA rule | `rules/candidates/` first; see `rules/README.md` |
| Change scoring tiers | `src/guardian/capabilities/engine.py` (bump `ENGINE_VERSION`) |
| UI | `frontend/src/App.jsx`, `styles.css`; `npm run build` |

Bumping the version constants is what invalidates cached results. Skipping it
means old results are silently reused.
