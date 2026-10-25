# Handoff: status, testing and remaining work

This document is for whoever picks up KRAIT next. It covers what works,
how it was verified, how far the results can be trusted, and what is left to
do, in priority order. Read [README.md](README.md) first for setup.

Last updated: 2026-10-20.

---

## 0. Update 2026-10-25: native analysis and profile verdict

Branch `feat/native-analysis-accuracy`. Fast mode now includes a Ghidra-free
instruction-level pass (`capabilities/native.py`, capstone + `.pdata`): MSR /
port-I/O / CR-write sinks, recovered `MajorFunction` handlers and
`AddDevice`, and call-graph paths from handlers to catalogued sinks. The
deterministic verdict (v10) is a BYOVD *profile*: an unguarded primitive reachable
from the device-control handler of a small (<=450 functions), non-PnP driver.
Only a real authorisation check (`privilege_check`) clears a path; probing does not.

Fast-mode, deterministic, no LLM, strict counting:

| Corpus | n | Precision | Recall | Accuracy |
| --- | ---: | ---: | ---: | ---: |
| tuning (original 70) | 70 | 1.00 | 0.77 | 0.90 |
| validation (seed 7; overlaps tuning positives) | 80 | 1.00 | 0.83 | 0.91 |
| **held-out** (seed 99, SHA-256-disjoint from both) | 53 | 1.00 | 0.82 | 0.89 |

Caveats: rules were tuned on the first two sets; the held-out set was scored
once. It holds only 20 benign drivers, so precision 1.00 rests on few
negatives. Remaining misses are mostly loaders, WDF callback-only drivers,
packed drivers and large PnP drivers. The Gemini key supplied returned HTTP 402
(billing depleted), so the LLM layer was not re-measured; the Ghidra stage was
not re-benchmarked (its run was aborted at 14/70) and still adds paths in deep mode.

## 1. Current status

All planned components are built and working end to end:

| Component | State | Verified how |
| --- | --- | --- |
| Recursive discovery and extraction | done | unit tests; zip of drivers unpacked in UI test |
| Static capability engine | done | unit tests; 470 System32 drivers scanned |
| YARA layer (accepted / candidates) | done | unit tests; AsIO3 rule matches 1 of 470 drivers |
| Ghidra deep stage | done | real Ghidra 12.1.4 runs on 100 drivers (Windows and macOS) |
| Deterministic verdict | done | unit tests + held-out benchmark (§3.1) |
| LLM verdict (Gemini / Ollama) | done (Gemini measured; Ollama not) | 67 live Gemini verdicts in the held-out benchmark (§3.1); retry/backoff unit-tested |
| FastAPI backend + React UI | done | API tests; headless-Chromium render checks of every view, both themes, phone width |
| Benchmark harness | done | unit tests + four full corpus runs |
| Labelled corpus builder | done | `benchmarks/fetch_corpus.py`; 70 drivers, every download hash-verified |

Test suite: **167 tests pass** (`python -m pytest -q`).

Platform note: everything except the Windows-only paths in the docs runs on
macOS/arm64 as well (Python 3.14, JDK 21, Ghidra 12.1.4). The scanner only
reads PE files, so the host OS does not matter.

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

0. Build the corpus (reproducible; see README for what it pulls and from where):
   ```powershell
   python benchmarks/fetch_corpus.py --positives 30 --negatives 40
   ```
   This writes `benchmarks/corpus/` and `benchmarks/labels.local.csv` (both
   gitignored) plus a `provenance.json` recording every sample's source URL,
   family and publisher. To use your own samples instead:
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
7. Open the **Metrics** tab. Tile numbers must match the driver table: drivers
   analysed = row count, and the verdict legend counts = the chips in the
   table. "Show data tables" prints the same numbers as text.
8. Switch to the **Accuracy** view. It lists the runs in `work/benchmarks/`;
   the three counting modes change the scores and the confusion matrix
   together. With no runs on disk it shows the commands to produce one.
9. Toggle the theme (next to the title). Both themes must be readable, and the
   choice survives a reload.
10. With "reduce motion" enabled in the OS, the views must still render
    complete — no animation is load-bearing.

---

## 3. Results so far, and how much to trust them

### 3.1 Numbers — held-out corpus (2026-10-20)

**This is the headline result.** 70 drivers, none of which were used to tune
anything: 30 known-vulnerable samples from LOLDrivers spanning 11 capability
families, and 40 Microsoft inbox drivers pulled from Microsoft's symbol
server. Rebuild it with `python benchmarks/fetch_corpus.py` (same `--seed`,
same corpus).

Deep scan (Ghidra) both times; the only difference is who makes the final call.

| Counting mode | Verdict | Precision | Recall | F1 | Accuracy |
| --- | --- | ---: | ---: | ---: | ---: |
| strict | deterministic | **0.875** | 0.233 | 0.368 | 0.657 |
| strict | + Gemini LLM | 0.750 | **0.600** | **0.667** | **0.743** |
| lenient | deterministic | 0.444 | 0.933 | 0.602 | 0.471 |
| lenient | + Gemini LLM | 0.519 | 0.900 | 0.659 | 0.600 |
| decided only | deterministic | 0.875 | 0.778 | 0.824 | 0.800 |
| decided only | + Gemini LLM | 0.750 | 0.667 | 0.706 | 0.690 |

| | deterministic | + Gemini LLM |
| --- | ---: | ---: |
| TP / FP / TN / FN (strict) | 7 / 1 / 39 / 23 | 18 / 6 / 34 / 12 |
| Abstention | 55 of 70 (79%) | **28 of 70 (40%)** |
| Verdicts actually made by the LLM | — | 67 of 70 (3 fell back) |

**The LLM layer is doing real work, and it is a trade, not a free win.** It
roughly triples strict recall (7 → 18 true positives) and halves abstention,
at the cost of precision (1 → 6 false positives). Which one you want depends
on the deployment: a blocking gate wants the deterministic verdict, a review
queue wants the LLM. Model: `gemini-3.1-flash-lite` at temperature 0.

Fast scan (static + YARA only) on the same corpus, for comparison: *zero*
`vulnerable` verdicts, 63 of 70 inconclusive, strict recall 0.00. Static
evidence alone cannot commit, which is the design working as intended — but it
means fast mode is an inventory tool, not a detector.

Fast scan (static + YARA only) on the same corpus, for comparison: *zero*
`vulnerable` verdicts, 63 of 70 inconclusive, strict recall 0.00. Static
evidence alone cannot commit, which is the design working as intended — but it
means fast mode is an inventory tool, not a detector.

#### Per-family recall (deep, strict)

| Family | deterministic | + LLM | | Family | deterministic | + LLM |
| --- | ---: | ---: | --- | --- | ---: | ---: |
| io_port_access | 2/2 | 2/2 | | arbitrary_memory_rw | 0/3 | **3/3** |
| physical_memory | 2/3 | **3/3** | | process_control | 0/3 | **2/3** |
| hardware_vendor_io | 2/3 | 2/3 | | module_loading | 0/3 | **2/3** |
| msr_port_io | 1/2 | 1/2 | | unclassified | 0/3 | **2/3** |
| edr_killer | 0/1 | **1/1** | | callback_tampering | 0/3 | 0/3 |
| | | | | malicious_other | 0/4 | 0/4 |

The deterministic split is not random: it is exactly the rule in
`deterministic_verdict`. Only the hardware/memory primitives in
`HARDWARE_PRIMITIVES` escalate an unprotected path to `vulnerable`; every other
category deliberately stops at `inconclusive, review`. Those zero rows were the
engine declining to decide, not failing to detect — and the LLM column is the
evidence for that reading: it converts five of those families into real
detections without the engine changing at all.

Two families resist both: `callback_tampering` (0/3) and `malicious_other`
(0/4). Worth a look — the `malicious_other` samples are mostly loaders whose
danger is not a catalogued kernel capability at all.

**False positives.** Deterministic: one, `storport.sys` (dispatch-reachable
physical-memory path, no recognised check). With the LLM: six, all Microsoft
inbox drivers — `afd`, `volsnap`, `mountmgr`, `classpnp`, `mup`, `partmgr`.
That is the precision cost in concrete form, and the obvious next tuning
target: these are exactly the drivers that legitimately reach dangerous
capabilities behind checks the analysis cannot name.

#### Two decided false negatives, and what they show

| Driver | Why |
| --- | --- |
| `WinRing0x64.sys` | **Structural gap**: MSR and port access compile to `rdmsr`/`wrmsr`/`in`/`out` *instructions*, never imports. `WinRing0x64.sys` has a `rdmsr` at `0x1400014fa` and zero MSR-related imports, so the `model_specific_registers` and most of `io_port_access` catalog entries (`__readmsr`, `READ_PORT_UCHAR`, `__inbyte`, …) can never match from an import table. The driver scored 0 and was confidently called `not_vulnerable`. |
| `XiaoH.sys` | Scored 0 — no catalogued capability in its imports at all. |

The `WinRing0` case is worth fixing before any other accuracy work: see §4 P1-0.

### 3.2 How far these numbers go

1. **Held out, but one corpus.** Nothing here was used for tuning, which the
   previous round's numbers could not claim. It is still 70 drivers.
2. **Labels are assumptions.** "LOLDrivers entry ⇒ vulnerable" and "Microsoft
   inbox driver ⇒ benign" are both reasonable and both unverified per driver.
   `storport.sys` being the lone false positive is a label worth re-checking.
3. **Abstention dominates.** 79% inconclusive. Precision of 0.875 describes 8
   committed calls. Read every score next to the abstention rate.
4. **x64 only, one Ghidra version, one run.** Verdict stability across repeat
   runs has not been measured.
5. **Superseded numbers.** An earlier 30-driver run reported precision 1.00 /
   recall 1.00, but the catalog and verdict rule had been recalibrated against
   that same set, and it contained one positive. The table above replaces it.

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

### 3.4 Reproducing the LLM run

```powershell
guardian --llm gemini benchmark benchmarks/corpus --labels benchmarks/labels.local.csv ^
  --mode deep --output work/benchmarks/deep-llm
```

Ghidra evidence is cached per driver, so this takes minutes rather than the
hour the first deep run costs. It needs a working key on a free-tier account
and `GUARDIAN_GEMINI_MODEL=gemini-3.1-flash-lite` — see §5 for why the model
choice matters and how to tell a dead key from a dead billing account.

Not yet measured: **verdict stability**. The LLM runs at temperature 0 but is
not guaranteed deterministic, and every number in §3.1 comes from a single
pass. Run the same corpus twice and report the agreement rate before quoting
the LLM figures as settled.

---

## 4. Remaining work (priority order)

### P1: needed for credible results

0. **Detect MSR and port I/O at the instruction level.** This is now the
   biggest single accuracy gap. `model_specific_registers` and most of
   `io_port_access` are catalogued as *imports* (`__readmsr`, `__writemsr`,
   `READ_PORT_UCHAR`, `__inbyte`, …), but those are compiler intrinsics that
   compile to `rdmsr` / `wrmsr` / `in` / `out` instructions and never appear in
   an import table. **Both categories are therefore effectively dead under
   import-only analysis**, which is how `WinRing0x64.sys` — the canonical
   MSR-access vulnerable driver — scored 0 and was called `not_vulnerable`
   (§3.1). `capstone` is already a declared dependency and currently unused.
   Two steps:
   - Static: disassemble executable sections in `pe_inspect.py`, record
     `rdmsr`/`wrmsr`/`in`/`out` sites as evidence with their VA (a new `asm-`
     evidence kind), and bump `INSPECT_VERSION`. This lifts the affected
     drivers to `observed`/`exposed`.
   - Deep: teach `DriverPathEvidence.java` to treat those instructions as
     capability sinks inside dispatch-reachable functions, so they can reach
     `unprotected` like an API call does. Bump `GHIDRA_STAGE_VERSION`.

   Measure on the existing corpus afterwards; the msr_port_io and
   io_port_access families are the ones that should move.

1. ~~**More positives.**~~ Done. 30 LOLDrivers samples across 11 families, built
   reproducibly by `benchmarks/fetch_corpus.py`.
2. ~~**Held-out evaluation.**~~ Done. The 70-driver corpus in §3.1 was not used
   for any tuning. The old 30-driver numbers are superseded.
3. ~~**Report it properly.**~~ Done: per-family recall, confusion matrix and
   abstention rate are in §3.1, and the **Accuracy** view in the web UI renders
   any benchmark run from `work/benchmarks/`.
4. ~~**Measure the LLM layer**~~ Done (§3.1): it triples strict recall and
   halves abstention, at a precision cost of five extra false positives, all
   Microsoft inbox drivers. **Now the priority is that precision cost** — work
   out what `afd`, `volsnap`, `mountmgr`, `classpnp`, `mup` and `partmgr` have
   in common that the prompt or the evidence bundle is not conveying, and
   re-measure. Also run the corpus twice to report verdict stability.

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
    127.0.0.1 and do not expose it on a network. The Accuracy view only reads
    benchmark results; it cannot start a benchmark run.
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
- **Gemini billing, not quota.** An out-of-credit AI Studio project returns
  HTTP **402** on every model, including ones the `models` listing shows as
  available. The listing endpoint still answers 200, so "the key works" is not
  evidence the verdict path works — scan one driver with `--llm gemini` and
  check `fallback_reason` in the report. `:countTokens` is free and also
  answers 200 on a dead project, so it tells key validity apart from billing
  state: key bad ⇒ countTokens fails; billing dead ⇒ countTokens passes and
  `:generateContent` 402s.
- **A 402 kills every key on the billing account**, not just one project, so
  minting a fresh key under the same account does not help. A key from an
  unrelated account does.
- **Pick the model for the free tier.** Gemini 3.x *Flash* free allowance is
  small (reported ~20 requests/day); *Flash-Lite* is far larger (~500/day). A
  70-driver benchmark needs the latter, so `.env` sets
  `GUARDIAN_GEMINI_MODEL=gemini-3.1-flash-lite`. On 3.x Flash the run would
  silently become mostly deterministic fallback — which is what happened to the
  earlier 30-driver run (16 of 30 hit HTTP 429).
- **A non-Windows Python may not trust the system CA store.** Homebrew/pyenv
  builds fail `fetch_corpus.py` downloads with `CERTIFICATE_VERIFY_FAILED`;
  the script uses certifi's bundle when it is installed. Verification is never
  disabled.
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
| UI shell, routing, scan flow | `frontend/src/App.jsx`; `npm run build` |
| Metrics tab | `frontend/src/Metrics.jsx` (composition), `charts.jsx` (bars, tiles, tooltips) |
| Accuracy view | `frontend/src/Accuracy.jsx`; data from `GET /api/benchmarks` |
| Theme tokens, chart colours, animation | `frontend/src/styles.css` (tokens at the top; motion at the bottom) |
| Scan-level metric numbers | `_metrics()` in `src/guardian/reporting/report.py` |
| Corpus building | `benchmarks/fetch_corpus.py` |

Bumping the version constants is what invalidates cached results. Skipping it
means old results are silently reused.
