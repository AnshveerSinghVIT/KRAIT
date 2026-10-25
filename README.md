# KRAIT — Driver Guardian

Defensive triage for Windows kernel drivers. Point it at a driver, an installer
or an archive; it unpacks everything recursively, finds every kernel driver
inside, and decides whether each one is a **bring-your-own-vulnerable-driver
(BYOVD)** risk: a dangerous kernel capability exposed to user mode without
adequate access control.

Every conclusion is tied to evidence (imports, strings, YARA matches, Ghidra
call paths), and each piece of evidence has an ID. The final verdict, from a
deterministic engine or optionally an LLM, must cite those IDs. An LLM verdict
that invents or omits citations is rejected automatically.

> Pentest-lab course project. The tool only *reads* binaries. It never loads,
> installs or executes a driver.

## How it works

```
input file/folder/archive
  └─ discovery: recursive unpack (zip/cab/msi/7z/...), carving, dedup by SHA-256
       └─ static: PE inspection → capability catalog → YARA rules
            └─ native: x64 instruction pass (capstone + .pdata): MSR / port-I/O /
                 CR-write sinks, recovered IRP handlers, call paths to sinks
            └─ deep (optional): Ghidra headless → dispatch handlers → call paths
                 to dangerous APIs → which access checks sit on each path
                 └─ verdict: deterministic, or LLM (Gemini/Ollama) with cited evidence
                      └─ JSON + Markdown report, web UI
```

Findings move up confidence tiers only with stronger evidence:

| Tier | Meaning | Needs |
| --- | --- | --- |
| `observed` | capability present in the binary | imports |
| `exposed` | ...and the driver has a user-mode interface | device names / IoCreateDevice |
| `reachable` | ...and code reaches it from a dispatch handler, with a check on the path | Ghidra |
| `unprotected` | ...reachable with **no** access check found on the path | Ghidra |
| `known_vulnerable` | an analyst-reviewed YARA rule identifies the driver | rules/accepted |

The deterministic verdict looks for the BYOVD *profile*: a dangerous primitive
reachable from the device-control handler of a small, single-purpose driver
that is not a PnP hardware driver, with no real authorisation check on the
path (buffer probing does not count). Large subsystem drivers and PnP hardware
drivers that reach the same APIs legitimately stay out of the `vulnerable` bucket.

Verdicts are `vulnerable`, `not_vulnerable` or `inconclusive`. *Inconclusive*
is a deliberate abstention when the evidence does not settle the question.

## Setup (Windows)

Requirements: Python 3.11+, JDK 21+ (for Ghidra), Node 18+ (only to rebuild
the UI). 7-Zip is optional but needed for some archive formats.

```powershell
git clone https://github.com/AnshveerSinghVIT/KRAIT.git
cd KRAIT
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"

# Deep analysis: unzip Ghidra 12.x into tools\ (gitignored) or set GHIDRA_HOME
#   tools\ghidra_12.1.4_PUBLIC\support\analyzeHeadless.bat must exist

# Optional LLM verdicts: copy the template and add your key
copy .env.example .env

# Web UI: build once
cd frontend; npm install; npm run build; cd ..

guardian config      # shows whether Ghidra / 7-Zip / LLM were detected
```

## Usage

```powershell
guardian scan C:\path\to\driver.sys                  # fast: static + YARA
guardian scan C:\path\to\folder --mode deep          # + Ghidra code paths (~30 s/driver)
guardian --llm gemini scan C:\path\to\driver.sys --mode deep   # + LLM verdict
guardian --llm ollama scan C:\path\to\driver.sys --mode deep   # + local Ollama verdict
guardian serve                                       # web UI at http://127.0.0.1:8077
guardian benchmark <corpus> --labels labels.csv --mode deep    # accuracy vs ground truth
guardian jobs                                        # recent scans
guardian report <job_id>                             # regenerate a report
```

Reports are written to `work\reports\` (gitignored).

By default the AI **arbitrates only drivers the rules left `inconclusive`**;
rule verdicts that already committed are kept. Set `GUARDIAN_LLM_SCOPE=all` to
let it decide every driver (measured worse on held-out data, see below). Gemini
calls are paced to `GUARDIAN_GEMINI_RPM` requests per minute (default 10) and
per-minute 429s are retried.

For the local AI provider, install Ollama, then run `ollama pull qwen3:4b`.
The web UI enables **Deep + AI** when it finds either a configured Gemini key
or that local Ollama model. The AI sees the structured static and Ghidra
evidence bundle, never the driver bytes. A requested deep scan now fails
clearly if Ghidra is missing instead of silently becoming a fast scan.

### The web UI

`guardian serve` has two views:

- **Triage** — the scan list, the ranked driver table, and a per-scan
  **Metrics** tab: verdict distribution, the confidence ladder (how many
  findings reached each tier), which capabilities turned up, the evidence
  behind the verdicts, and how decisive the run was.
- **Accuracy** — the benchmark results from `work\benchmarks\`, with the
  confusion matrix and all three counting modes (strict / lenient / decided
  only). Empty until you run `guardian benchmark`.

Light and dark themes; the toggle is next to the title. Every chart has a
matching data table for screen readers, and all motion is disabled under
`prefers-reduced-motion`.

### Measured accuracy

Fast mode (static + native analysis, no Ghidra), strict counting
(inconclusive counts as benign):

| Run | Drivers | Precision | Recall | Accuracy |
| --- | ---: | ---: | ---: | ---: |
| Tuning corpus | 70 | 1.00 | 0.77 | 0.90 |
| Validation corpus (overlaps tuning positives) | 80 | 1.00 | 0.83 | 0.91 |
| **Held-out** (SHA-256-disjoint from both) | 53 | 1.00 | 0.82 | 0.89 |
| Held-out + Gemini arbiter | 53 | 0.90 | 0.85 | 0.85 |
| Held-out + Gemini deciding everything | 53 | 0.89 | 0.73 | 0.77 |

Caveats: rules were tuned on the first two corpora; the held-out set has only
20 benign drivers (all Microsoft inbox) so precision rests on few negatives.
Remaining misses are loaders, WDF-callback-only drivers, packed drivers and
large PnP drivers. See HANDOFF.md section 0 for details.

### Building a labelled corpus

`benchmarks/fetch_corpus.py` builds the corpus the benchmark scores against,
from two public sources, so the result is reproducible:

```powershell
python benchmarks/fetch_corpus.py --positives 30 --negatives 40
```

- **Positives** come from [LOLDrivers](https://www.loldrivers.io/), selected to
  span capability families (physical memory, MSR, port I/O, process control, …)
  rather than whichever entries come first. Selection is seeded, so the same
  `--seed` rebuilds the same corpus.
- **Negatives** are Microsoft inbox drivers, located through
  [Winbindex](https://winbindex.m417z.com) and downloaded from Microsoft's
  public symbol server.

Every download is hash-verified and `benchmarks/labels.local.csv` is keyed by
the SHA-256 actually computed from the bytes on disk. Samples land in
`benchmarks/corpus/` (gitignored).

> The positives are real vulnerable and malicious Windows kernel drivers. The
> tool only ever reads them, but keep them on a machine where they cannot be
> loaded, and do not copy them to a Windows host.

## Repository layout

| Path | What |
| --- | --- |
| `src/guardian/discovery/`, `extraction/`, `identification/` | recursive unpacking, file typing, provenance |
| `src/guardian/capabilities/` | PE inspection, capability catalog (`data/capabilities.json`), scoring engine |
| `src/guardian/yara_scan/`, `rules/` | YARA layer; `rules/accepted` is authoritative, `rules/candidates` informational |
| `src/guardian/ghidra/`, `ghidra_scripts/DriverPathEvidence.java` | Ghidra headless orchestration and the path-analysis script |
| `src/guardian/verdict/` | evidence bundle, LLM providers, citation validator, deterministic fallback |
| `src/guardian/pipeline.py`, `storage/` | scan orchestration, SQLite manifest and analysis cache |
| `src/guardian/api/`, `frontend/` | FastAPI backend and React UI |
| `src/guardian/benchmark.py`, `benchmarks/` | labelled-corpus accuracy measurement; `fetch_corpus.py` builds the corpus |
| `tests/` | unit and integration tests |

## Testing

```powershell
python -m pytest -q
```

See **[HANDOFF.md](HANDOFF.md)** for the full test procedure, current results,
known limitations and the list of remaining work.
