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
guardian serve                                       # web UI at http://127.0.0.1:8077
guardian benchmark <corpus> --labels labels.csv --mode deep    # accuracy vs ground truth
guardian jobs                                        # recent scans
guardian report <job_id>                             # regenerate a report
```

Reports are written to `work\reports\` (gitignored).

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
| `src/guardian/benchmark.py`, `benchmarks/` | labelled-corpus accuracy measurement |
| `tests/` | unit and integration tests |

## Testing

```powershell
python -m pytest -q
```

See **[HANDOFF.md](HANDOFF.md)** for the full test procedure, current results,
known limitations and the list of remaining work.
