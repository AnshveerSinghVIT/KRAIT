"""SQLite manifest: jobs, blobs, artifact provenance, analysis cache."""
from __future__ import annotations

import pytest

from guardian.storage import Store


def test_job_lifecycle(store: Store):
    jid = store.create_job("/in/pkg.zip", "pkg.zip", "fast", {"llm": False})
    j = store.get_job(jid)
    assert j["status"] == "queued" and j["options"] == {"llm": False}
    store.update_job(jid, status="running", stage="discovery", stats={"found": 3})
    j = store.get_job(jid)
    assert j["status"] == "running" and j["stats"] == {"found": 3}
    assert j["updated"] >= j["created"]
    assert store.list_jobs()[0]["id"] == jid


def test_blob_is_inserted_once(store: Store):
    sha = "a" * 64
    assert store.upsert_blob(sha, 100, "pe", "PE32+ x64 driver", True, "x64") is True
    assert store.upsert_blob(sha, 100, "pe", "PE32+ x64 driver", True, "x64") is False


def test_parent_chain_and_origins(store: Store):
    jid = store.create_job("/in/a.zip", "a.zip", "fast", {})
    sha = "b" * 64
    root = store.add_artifact(job_id=jid, parent_id=None, sha256="c" * 64, name="a.zip",
                              kind="zip", method="input", depth=0, size=10)
    mid = store.add_artifact(job_id=jid, parent_id=root, sha256="d" * 64, name="inner.zip",
                             kind="zip", method="7z", depth=1, size=8, member_path="pkg/inner.zip")
    leaf = store.add_artifact(job_id=jid, parent_id=mid, sha256=sha, name="hw.sys",
                              kind="pe", method="7z", depth=2, size=4, member_path="x64/hw.sys",
                              relevance="driver")
    chain = store.parent_chain(leaf)
    assert [c["name"] for c in chain] == ["a.zip", "inner.zip", "hw.sys"]

    # Same content found again under a different parent keeps both origins.
    store.add_artifact(job_id=jid, parent_id=root, sha256=sha, name="copy.sys",
                       kind="pe", method="7z", depth=1, size=4, duplicate_of=leaf)
    origins = store.origins_of(sha)
    assert len(origins) == 2
    assert store.first_artifact_for_sha(jid, sha)["id"] == leaf


def test_parent_chain_survives_a_cycle(store: Store):
    """A corrupted parent link must not hang the traversal."""
    jid = store.create_job("/in/x", "x", "fast", {})
    a = store.add_artifact(job_id=jid, parent_id=None, sha256=None, name="a",
                           kind="unknown", method="input", depth=0, size=0)
    b = store.add_artifact(job_id=jid, parent_id=a, sha256=None, name="b",
                           kind="unknown", method="input", depth=1, size=0)
    store.update_artifact(a, parent_id=b)
    assert len(store.parent_chain(b)) == 2


def test_analysis_cache_is_keyed_by_version(store: Store):
    sha = "e" * 64
    store.put_analysis(sha, "pe_inspect", "v1", "ok", {"imports": 12}, duration=0.5)
    assert store.get_analysis(sha, "pe_inspect", "v1")["result"] == {"imports": 12}
    # A tool/pipeline version bump invalidates the cached result.
    assert store.get_analysis(sha, "pe_inspect", "v2") is None
    store.put_analysis(sha, "pe_inspect", "v2", "ok", {"imports": 13})
    assert store.latest_analysis(sha, "pe_inspect")["result"] == {"imports": 13}


def test_failed_analysis_is_recorded_not_cached_as_success(store: Store):
    sha = "f" * 64
    store.put_analysis(sha, "ghidra", "v1", "error", None, error="timeout after 600s")
    row = store.get_analysis(sha, "ghidra", "v1")
    assert row["status"] == "error" and "timeout" in row["error"]
    assert store.latest_analysis(sha, "ghidra") is None


def test_events_stream_incrementally(store: Store):
    jid = store.create_job("/in/x", "x", "fast", {})
    for i in range(5):
        store.event(jid, "discovery", f"msg {i}")
    first = store.events(jid)
    assert len(first) == 5
    assert store.events(jid, after_id=first[-1]["id"]) == []
    store.event(jid, "discovery", "boom", "error")
    assert len(store.events(jid, after_id=first[-1]["id"])) == 1
    assert store.recent_errors()[0]["message"] == "boom"


def test_dashboard_counts(store: Store):
    jid = store.create_job("/in/x", "x", "fast", {})
    sha = "1" * 64
    for name in ("a.sys", "b.sys"):
        store.add_artifact(job_id=jid, parent_id=None, sha256=sha, name=name,
                           kind="pe", method="input", depth=0, size=1, relevance="driver")
    store.add_artifact(job_id=jid, parent_id=None, sha256="2" * 64, name="c.txt",
                       kind="text", method="input", depth=0, size=1, relevance="skipped")
    c = store.dashboard_counts()
    assert c["artifacts"] == 3 and c["unique_blobs"] == 2 and c["driver_candidates"] == 1
    assert c["jobs"]["queued"] == 1
