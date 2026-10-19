"""YARA scanner: namespaces, authority, degradation on bad/missing rules."""
from pathlib import Path

import pytest

from guardian.yara_scan import ACCEPTED_NS, CANDIDATE_NS, YaraScanner

yara = pytest.importorskip("yara")

ACCEPTED_RULE = """
rule Test_Accepted { strings: $a = "GUARDIAN_ACCEPTED_MARKER" condition: $a }
"""
CANDIDATE_RULE = """
rule Test_Candidate { meta: confidence = "low" strings: $a = "GUARDIAN_CANDIDATE_MARKER" condition: $a }
"""


def _rules(tmp_path: Path, accepted: str | None = ACCEPTED_RULE,
           candidate: str | None = CANDIDATE_RULE) -> Path:
    root = tmp_path / "rules"
    (root / ACCEPTED_NS).mkdir(parents=True)
    (root / CANDIDATE_NS).mkdir(parents=True)
    if accepted is not None:
        (root / ACCEPTED_NS / "a.yar").write_text(accepted)
    if candidate is not None:
        (root / CANDIDATE_NS / "c.yara").write_text(candidate)
    return root


def _target(tmp_path: Path, payload: bytes) -> Path:
    p = tmp_path / "sample.bin"
    p.write_bytes(b"MZ" + b"\x00" * 64 + payload)
    return p


def test_accepted_match_is_authoritative(tmp_path):
    res = YaraScanner(_rules(tmp_path)).scan_file(_target(tmp_path, b"GUARDIAN_ACCEPTED_MARKER"))
    assert res.available and res.ok
    assert res.match_names() == ["Test_Accepted"]
    assert res.matches[0].namespace == ACCEPTED_NS
    assert res.known_vulnerable
    assert res.authoritative_rules == ["Test_Accepted"]
    assert res.matches[0].locations  # offsets recorded


def test_candidate_match_is_informational_only(tmp_path):
    res = YaraScanner(_rules(tmp_path)).scan_file(_target(tmp_path, b"GUARDIAN_CANDIDATE_MARKER"))
    assert res.match_names() == ["Test_Candidate"]
    assert res.matches[0].namespace == CANDIDATE_NS
    assert res.matches[0].meta == {"confidence": "low"}
    assert not res.known_vulnerable


def test_no_match(tmp_path):
    res = YaraScanner(_rules(tmp_path)).scan_file(_target(tmp_path, b"nothing here"))
    assert res.available and res.matches == [] and not res.known_vulnerable
    assert res.rule_count == 2


def test_missing_rules_dir_degrades(tmp_path):
    res = YaraScanner(tmp_path / "absent").scan_file(_target(tmp_path, b"x"))
    assert not res.available
    assert "no rule files" in res.reason


def test_broken_rule_degrades_with_reason(tmp_path):
    root = _rules(tmp_path, accepted="rule Broken { condition: }")
    scanner = YaraScanner(root)
    assert not scanner.available
    res = scanner.scan_file(_target(tmp_path, b"GUARDIAN_CANDIDATE_MARKER"))
    assert not res.available and "compilation failed" in res.reason


def test_unreadable_target_is_not_fatal(tmp_path):
    res = YaraScanner(_rules(tmp_path)).scan_file(tmp_path / "missing.bin")
    assert res.available and not res.ok and "match failed" in res.reason


def test_fingerprint_changes_with_rule_content(tmp_path):
    root = _rules(tmp_path)
    before = YaraScanner(root).fingerprint()
    (root / ACCEPTED_NS / "a.yar").write_text(ACCEPTED_RULE + "\n// edited\n")
    assert YaraScanner(root).fingerprint() != before


def test_shipped_rules_compile():
    root = Path(__file__).resolve().parents[2] / "rules"
    scanner = YaraScanner(root)
    assert scanner.available, scanner._reason
