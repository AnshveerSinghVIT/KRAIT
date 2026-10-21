"""Accuracy benchmark against a labelled driver corpus.

Scans a corpus (known-vulnerable samples plus a benign baseline), matches each
analysed driver to a ground-truth label, and scores the verdicts.

Labels come from a CSV with columns ``key,label`` where ``key`` is a SHA-256
or a file name and ``label`` is ``vulnerable`` or ``benign``. SHA-256 matches
win over file-name matches, because the same file name can carry different
builds.

"Inconclusive" is the verdict's honest abstention, so it is never silently
folded into right or wrong. Metrics are reported three ways:

  strict    inconclusive counts as "not vulnerable" (what an automated gate
            that only blocks on "vulnerable" would do)
  lenient   inconclusive counts as "vulnerable" (what a triage queue that
            reviews anything not cleared would do)
  decided   inconclusive results are excluded (accuracy of committed calls)

plus the abstention rate itself.
"""
from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional

from .config import Config, get_config
from .pipeline import run_scan
from .reporting import build_report
from .storage import Store

LABELS = ("vulnerable", "benign")


def load_labels(path: Path | str) -> dict:
    """Return {lower-cased key: label} from a CSV (header optional)."""
    labels: dict[str, str] = {}
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for row in csv.reader(fh):
            if len(row) < 2 or not row[0].strip() or row[0].strip().startswith("#"):
                continue
            key, label = row[0].strip().lower(), row[1].strip().lower()
            if key == "key" and label == "label":
                continue  # header
            if label not in LABELS:
                raise ValueError(f"invalid label {label!r} for {key!r}; expected one of {LABELS}")
            labels[key] = label
    return labels


@dataclass
class Item:
    name: str
    sha256: str
    label: Optional[str]
    verdict: Optional[str]
    source: Optional[str]
    risk_band: Optional[str]
    risk_score: Optional[int]
    matched_by: Optional[str]


@dataclass
class Metrics:
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0

    @property
    def precision(self) -> Optional[float]:
        d = self.tp + self.fp
        return round(self.tp / d, 4) if d else None

    @property
    def recall(self) -> Optional[float]:
        d = self.tp + self.fn
        return round(self.tp / d, 4) if d else None

    @property
    def f1(self) -> Optional[float]:
        p, r = self.precision, self.recall
        return round(2 * p * r / (p + r), 4) if p and r else None

    @property
    def accuracy(self) -> Optional[float]:
        n = self.tp + self.fp + self.tn + self.fn
        return round((self.tp + self.tn) / n, 4) if n else None

    def as_dict(self) -> dict:
        d = asdict(self)
        d.update(precision=self.precision, recall=self.recall, f1=self.f1, accuracy=self.accuracy)
        return d


@dataclass
class BenchmarkResult:
    job_id: str
    mode: str = "fast"
    ai_requested: bool = False
    ai_model: Optional[str] = None
    ai_decisions: int = 0
    ai_fallbacks: int = 0
    ghidra_failures: int = 0
    labelled: int = 0
    unlabelled: int = 0
    inconclusive: int = 0
    strict: Metrics = field(default_factory=Metrics)
    lenient: Metrics = field(default_factory=Metrics)
    decided: Metrics = field(default_factory=Metrics)
    items: list = field(default_factory=list)
    missing_labels: list = field(default_factory=list)  # labelled keys never seen in the scan

    @property
    def abstention_rate(self) -> Optional[float]:
        return round(self.inconclusive / self.labelled, 4) if self.labelled else None

    def as_dict(self) -> dict:
        return {
            "job_id": self.job_id, "mode": self.mode,
            "ai_requested": self.ai_requested, "ai_model": self.ai_model,
            "ai_decisions": self.ai_decisions, "ai_fallbacks": self.ai_fallbacks,
            "ghidra_failures": self.ghidra_failures,
            "labelled": self.labelled, "unlabelled": self.unlabelled,
            "inconclusive": self.inconclusive, "abstention_rate": self.abstention_rate,
            "strict": self.strict.as_dict(), "lenient": self.lenient.as_dict(),
            "decided": self.decided.as_dict(),
            "items": [asdict(i) for i in self.items], "missing_labels": self.missing_labels,
        }


def _tally(m: Metrics, truth_vuln: bool, predicted_vuln: bool) -> None:
    if truth_vuln and predicted_vuln:
        m.tp += 1
    elif truth_vuln:
        m.fn += 1
    elif predicted_vuln:
        m.fp += 1
    else:
        m.tn += 1


def score(report: dict, labels: dict, default_label: Optional[str] = None) -> BenchmarkResult:
    """Score a scan report's driver verdicts against ground-truth labels."""
    res = BenchmarkResult(job_id=report["job"]["id"])
    analysis = ((report.get("job") or {}).get("stats") or {}).get("analysis") or {}
    res.mode = "deep" if analysis.get("deep") else "fast"
    res.ai_requested = bool(analysis.get("ai_requested"))
    if analysis.get("ai_provider") and analysis.get("ai_model"):
        res.ai_model = f"{analysis['ai_provider']}:{analysis['ai_model']}"
    res.ai_decisions = int(analysis.get("ai_decisions", 0) or 0)
    res.ai_fallbacks = int(analysis.get("ai_fallbacks", 0) or 0)
    res.ghidra_failures = int(analysis.get("ghidra_failures", 0) or 0)
    used: set[str] = set()
    for d in report.get("driver_assessments", []):
        sha = (d.get("sha256") or "").lower()
        name = (d.get("name") or "").lower()
        if sha in labels:
            label, matched_by = labels[sha], "sha256"
            used.add(sha)
        elif name in labels:
            label, matched_by = labels[name], "name"
            used.add(name)
        else:
            label, matched_by = default_label, ("default" if default_label else None)
        v = d.get("verdict") or {}
        if v.get("source") == "llm" and v.get("model"):
            res.ai_model = v["model"]
        a = d.get("assessment") or {}
        item = Item(name=d.get("name"), sha256=sha, label=label, verdict=v.get("verdict"),
                    source=v.get("source"), risk_band=a.get("risk_band"),
                    risk_score=a.get("risk_score"), matched_by=matched_by)
        res.items.append(item)
        if label is None:
            res.unlabelled += 1
            continue
        res.labelled += 1
        truth = label == "vulnerable"
        verdict = item.verdict or "inconclusive"
        if verdict == "inconclusive":
            res.inconclusive += 1
            _tally(res.strict, truth, False)
            _tally(res.lenient, truth, True)
        else:
            predicted = verdict == "vulnerable"
            _tally(res.strict, truth, predicted)
            _tally(res.lenient, truth, predicted)
            _tally(res.decided, truth, predicted)
    res.missing_labels = sorted(k for k in labels if k not in used)
    return res


def render_markdown(res: BenchmarkResult) -> str:
    def row(name: str, m: Metrics) -> str:
        f = lambda x: "—" if x is None else f"{x:.3f}"  # noqa: E731
        return (f"| {name} | {m.tp} | {m.fp} | {m.tn} | {m.fn} | {f(m.precision)} | "
                f"{f(m.recall)} | {f(m.f1)} | {f(m.accuracy)} |")

    lines = [
        "# Driver Guardian benchmark",
        "",
        f"- Job: `{res.job_id}`",
        f"- Mode: {res.mode}{' (Ghidra)' if res.mode == 'deep' else ' (static only)'}",
        f"- Labelled drivers scored: {res.labelled} (unlabelled skipped: {res.unlabelled})",
        f"- Inconclusive: {res.inconclusive}"
        + (f" ({res.abstention_rate:.1%} abstention)" if res.abstention_rate is not None else ""),
        f"- AI verdicts: {res.ai_decisions} used; {res.ai_fallbacks} fell back to rules"
        if res.ai_requested else "- AI verdicts: not requested",
        f"- AI model: {res.ai_model}" if res.ai_model else "",
        f"- Ghidra failures: {res.ghidra_failures}" if res.mode == "deep" else "",
        "",
        "| Metric set | TP | FP | TN | FN | Precision | Recall | F1 | Accuracy |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        row("strict (inconclusive = benign)", res.strict),
        row("lenient (inconclusive = vulnerable)", res.lenient),
        row("decided only", res.decided),
        "",
        "## Per-driver results",
        "",
        "| Driver | Label | Verdict | Source | Risk | Matched by |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for i in sorted(res.items, key=lambda i: ((i.label or "~"), i.name or "")):
        wrong = (i.label == "vulnerable" and i.verdict == "not_vulnerable") or \
                (i.label == "benign" and i.verdict == "vulnerable")
        mark = " ⚠" if wrong else ""
        lines.append(f"| {i.name}{mark} | {i.label or '—'} | {i.verdict or '—'} | {i.source or '—'} | "
                     f"{i.risk_band or '—'} ({i.risk_score if i.risk_score is not None else '—'}) | "
                     f"{i.matched_by or '—'} |")
    if res.missing_labels:
        lines += ["", "## Labels with no matching driver in the scan", ""]
        lines += [f"- `{k}`" for k in res.missing_labels]
    return "\n".join(lines) + "\n"


def run_benchmark(corpus: Path | str, labels_path: Path | str, output_dir: Path | str,
                  mode: str = "fast", default_label: Optional[str] = None,
                  cfg: Optional[Config] = None, progress=None) -> tuple[BenchmarkResult, dict]:
    """Scan ``corpus``, score it against ``labels_path``, and write results."""
    cfg = cfg or get_config()
    labels = load_labels(labels_path)
    store = Store(cfg.db_path)
    try:
        job_id = run_scan(corpus, mode=mode, store=store, cfg=cfg, progress=progress)
        report = build_report(store, job_id)
    finally:
        store.close()
    res = score(report, labels, default_label=default_label)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = {"json": out / f"benchmark-{job_id}.json", "markdown": out / f"benchmark-{job_id}.md"}
    paths["json"].write_text(json.dumps(res.as_dict(), indent=2) + "\n", encoding="utf-8")
    paths["markdown"].write_text(render_markdown(res), encoding="utf-8")
    return res, paths
