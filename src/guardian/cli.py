"""Command-line interface for Driver Guardian."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .config import Config, LLMConfig
from .pipeline import run_and_report
from .reporting import build_report, write_reports
from .storage import Store


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="guardian",
        description="Recursively inventory Windows-driver packages and statically assess discovered PE files.",
    )
    parser.add_argument("--work-dir", type=Path, help="runtime directory (default: project work directory)")
    parser.add_argument("--database", type=Path, help="SQLite manifest path (default: <work-dir>/guardian.sqlite)")
    parser.add_argument("--llm", choices=["off", "gemini", "ollama"],
                        help="final-verdict LLM (default: $GUARDIAN_LLM or off). Gemini reads "
                             "GEMINI_API_KEY from .env; only the structured evidence bundle "
                             "(hashes, API names, evidence IDs) is sent, never the binary")
    parser.add_argument("--version", action="version", version="driver-guardian 0.1.0")
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")

    scan = commands.add_parser("scan", help="scan a file or directory and write reports")
    scan.add_argument("input", type=Path, help="file or directory to scan")
    scan.add_argument("--mode", default="fast", choices=["fast", "deep"],
                      help="fast: static analysis only; deep: also run Ghidra code-path "
                           "analysis on drivers when Ghidra is available (default: fast)")
    scan.add_argument("--output", type=Path, help="report directory (default: <work-dir>/reports)")

    report = commands.add_parser("report", help="write fresh reports for an existing job")
    report.add_argument("job_id", help="job identifier printed by the scan command")
    report.add_argument("--output", type=Path, help="report directory (default: <work-dir>/reports)")

    jobs = commands.add_parser("jobs", help="list recent jobs as JSON")
    jobs.add_argument("--limit", type=int, default=20, help="maximum number of jobs (default: 20)")

    commands.add_parser("config", help="show the resolved runtime configuration as JSON")

    bench = commands.add_parser("benchmark", help="scan a labelled corpus and score the verdicts")
    bench.add_argument("corpus", type=Path, help="directory of samples to scan")
    bench.add_argument("--labels", type=Path, required=True,
                       help="CSV of key,label (key = SHA-256 or file name; label = vulnerable|benign)")
    bench.add_argument("--mode", default="fast", choices=["fast", "deep"])
    bench.add_argument("--unlabelled-as", choices=["benign"], default=None,
                       help="treat drivers missing from the labels file as benign "
                            "(e.g. a System32 baseline); default: skip them")
    bench.add_argument("--output", type=Path, help="results directory (default: <work-dir>/benchmarks)")

    serve = commands.add_parser("serve", help="run the FastAPI backend (and UI if built)")
    serve.add_argument("--host", default="127.0.0.1", help="bind host (default: 127.0.0.1)")
    serve.add_argument("--port", type=int, default=8077, help="bind port (default: 8077)")
    return parser


def _config(args: argparse.Namespace) -> Config:
    work_dir = args.work_dir.resolve() if args.work_dir else None
    database = args.database.resolve() if args.database else None
    cfg = Config(db_path=database) if work_dir is None else Config(work_dir=work_dir, db_path=database)
    if getattr(args, "llm", None):
        cfg.llm = LLMConfig(enabled=args.llm != "off",
                            provider=args.llm if args.llm != "off" else cfg.llm.provider)
    return cfg


def _report_dir(cfg: Config, supplied: Path | None) -> Path:
    return supplied.resolve() if supplied else cfg.work_dir / "reports"


def _scan(args: argparse.Namespace, cfg: Config) -> int:
    source = args.input.resolve()
    if not source.exists():
        raise FileNotFoundError(f"scan input does not exist: {source}")
    report_dir = _report_dir(cfg, args.output)
    store = Store(cfg.db_path)
    try:
        job_id, report, paths = run_and_report(
            source,
            report_dir,
            mode=args.mode,
            store=store,
            cfg=cfg,
            progress=lambda message: print(message, file=sys.stderr),
        )
    finally:
        store.close()
    print(f"Scan complete: {job_id}")
    print(f"Artifacts: {report['summary']['artifacts']}")
    print(f"JSON report: {paths['json']}")
    print(f"Markdown report: {paths['markdown']}")
    return 0


def _report(args: argparse.Namespace, cfg: Config) -> int:
    store = Store(cfg.db_path)
    try:
        report = build_report(store, args.job_id)
        paths = write_reports(report, _report_dir(cfg, args.output))
    finally:
        store.close()
    print(f"JSON report: {paths['json']}")
    print(f"Markdown report: {paths['markdown']}")
    return 0


def _benchmark(args: argparse.Namespace, cfg: Config) -> int:
    from .benchmark import run_benchmark

    corpus = args.corpus.resolve()
    if not corpus.exists():
        raise FileNotFoundError(f"corpus does not exist: {corpus}")
    labels = args.labels.resolve()
    if not labels.is_file():
        raise FileNotFoundError(f"labels file does not exist: {labels}")
    out = args.output.resolve() if args.output else cfg.work_dir / "benchmarks"
    res, paths = run_benchmark(corpus, labels, out, mode=args.mode,
                               default_label=args.unlabelled_as, cfg=cfg,
                               progress=lambda m: print(m, file=sys.stderr))
    s, l = res.strict, res.lenient
    print(f"Scored {res.labelled} labelled drivers ({res.inconclusive} inconclusive)")
    print(f"Strict : precision={s.precision} recall={s.recall} f1={s.f1} accuracy={s.accuracy}")
    print(f"Lenient: precision={l.precision} recall={l.recall} f1={l.f1} accuracy={l.accuracy}")
    print(f"JSON: {paths['json']}")
    print(f"Markdown: {paths['markdown']}")
    return 0


def _serve(args: argparse.Namespace, cfg: Config) -> int:
    import uvicorn

    from .api import create_app
    from .config import set_config

    set_config(cfg)  # make this the process-wide config the app reads
    app = create_app(cfg)
    print(f"Driver Guardian API on http://{args.host}:{args.port} (docs at /docs)",
          file=sys.stderr)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


def _jobs(args: argparse.Namespace, cfg: Config) -> int:
    if args.limit < 1:
        raise ValueError("--limit must be at least 1")
    store = Store(cfg.db_path)
    try:
        print(json.dumps(store.list_jobs(limit=args.limit), indent=2, sort_keys=True))
    finally:
        store.close()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process-compatible exit status."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help(sys.stderr)
        return 2

    try:
        cfg = _config(args)
        if args.command == "scan":
            return _scan(args, cfg)
        if args.command == "report":
            return _report(args, cfg)
        if args.command == "jobs":
            return _jobs(args, cfg)
        if args.command == "serve":
            return _serve(args, cfg)
        if args.command == "benchmark":
            return _benchmark(args, cfg)
        if args.command == "config":
            print(json.dumps(cfg.summary(), indent=2, sort_keys=True))
            return 0
    except (FileNotFoundError, KeyError, OSError, RuntimeError, ValueError) as exc:
        print(f"guardian: error: {exc}", file=sys.stderr)
        return 1
    parser.error(f"unknown command: {args.command}")
    return 2  # pragma: no cover - argparse exits above


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
