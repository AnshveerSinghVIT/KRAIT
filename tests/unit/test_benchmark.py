"""Benchmark scoring: label matching, inconclusive handling, metrics, end-to-end."""
from __future__ import annotations

import pytest

from guardian.benchmark import load_labels, render_markdown, run_benchmark, score


def _report(*drivers) -> dict:
    return {"job": {"id": "job1"}, "driver_assessments": [
        {"name": n, "sha256": s, "verdict": {"verdict": v, "source": "deterministic"},
         "assessment": {"risk_band": "high", "risk_score": 60}}
        for n, s, v in drivers]}


def test_load_labels_header_comments_and_validation(tmp_path):
    p = tmp_path / "l.csv"
    p.write_text("key,label\n# comment\nABC,Vulnerable\nfoo.sys,benign\n")
    assert load_labels(p) == {"abc": "vulnerable", "foo.sys": "benign"}
    p.write_text("x.sys,malicious\n")
    with pytest.raises(ValueError, match="invalid label"):
        load_labels(p)


def test_sha_match_beats_name_match():
    res = score(_report(("a.sys", "s1", "vulnerable")), {"s1": "vulnerable", "a.sys": "benign"})
    assert res.items[0].matched_by == "sha256" and res.strict.tp == 1
    assert res.missing_labels == ["a.sys"]


def test_metrics_and_inconclusive_accounting():
    report = _report(
        ("v1.sys", "1", "vulnerable"),       # TP
        ("v2.sys", "2", "inconclusive"),     # abstain on a vulnerable one
        ("v3.sys", "3", "not_vulnerable"),   # FN
        ("b1.sys", "4", "not_vulnerable"),   # TN
        ("b2.sys", "5", "vulnerable"),       # FP
        ("b3.sys", "6", "inconclusive"),     # abstain on a benign one
        ("x.sys", "7", "vulnerable"),        # unlabelled
    )
    labels = {"1": "vulnerable", "2": "vulnerable", "3": "vulnerable",
              "4": "benign", "5": "benign", "6": "benign"}
    res = score(report, labels)
    assert res.labelled == 6 and res.unlabelled == 1 and res.inconclusive == 2
    assert (res.strict.tp, res.strict.fp, res.strict.tn, res.strict.fn) == (1, 1, 2, 2)
    assert (res.lenient.tp, res.lenient.fp, res.lenient.tn, res.lenient.fn) == (2, 2, 1, 1)
    assert (res.decided.tp, res.decided.fp, res.decided.tn, res.decided.fn) == (1, 1, 1, 1)
    assert res.abstention_rate == round(2 / 6, 4)
    assert res.decided.precision == 0.5 and res.decided.recall == 0.5
    md = render_markdown(res)
    assert "strict" in md and "v3.sys ⚠" in md and "b2.sys ⚠" in md


def test_default_label_for_unlabelled():
    res = score(_report(("x.sys", "7", "not_vulnerable")), {}, default_label="benign")
    assert res.labelled == 1 and res.strict.tn == 1 and res.items[0].matched_by == "default"


def test_run_benchmark_end_to_end(cfg, tmp_path, pe_bytes):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "plain.sys").write_bytes(pe_bytes(subsystem=1))
    labels = tmp_path / "labels.csv"
    labels.write_text("plain.sys,benign\n")
    res, paths = run_benchmark(corpus, labels, tmp_path / "out", cfg=cfg)
    assert res.labelled == 1
    assert paths["json"].is_file() and paths["markdown"].is_file()
