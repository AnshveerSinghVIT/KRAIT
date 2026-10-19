"""SQLite manifest: jobs, content blobs, artifact provenance, cached analyses.

Design notes
- ``blobs`` is keyed by SHA-256 (content identity). ``artifacts`` records every
  *location* a blob was found at, so one driver discovered in three installers
  is analyzed once but keeps three provenance chains.
- ``analyses`` caches per-content results keyed by (sha256, stage, cache_key);
  the cache key embeds tool/rule/pipeline versions so a version bump
  invalidates stale results automatically.
- WAL mode + one connection per thread keeps the API, scheduler and workers
  from blocking each other.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Iterable, Optional

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);

CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    created REAL NOT NULL,
    updated REAL NOT NULL,
    input_path TEXT NOT NULL,
    input_name TEXT NOT NULL,
    mode TEXT NOT NULL,
    options TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL,
    stage TEXT NOT NULL DEFAULT 'queued',
    stats TEXT NOT NULL DEFAULT '{}',
    error TEXT
);

CREATE TABLE IF NOT EXISTS blobs (
    sha256 TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    kind TEXT NOT NULL,
    description TEXT,
    driver_like INTEGER NOT NULL DEFAULT 0,
    machine TEXT,
    first_seen REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS artifacts (
    id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    parent_id TEXT,
    sha256 TEXT,
    name TEXT NOT NULL,
    member_path TEXT,
    stored_path TEXT,
    kind TEXT NOT NULL,
    description TEXT,
    method TEXT NOT NULL,
    depth INTEGER NOT NULL,
    size INTEGER NOT NULL,
    source_offset INTEGER,
    extension_mismatch INTEGER NOT NULL DEFAULT 0,
    relevance TEXT NOT NULL DEFAULT 'unknown',
    reason TEXT,
    duplicate_of TEXT,
    status TEXT NOT NULL DEFAULT 'discovered',
    error TEXT,
    created REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_art_job ON artifacts(job_id);
CREATE INDEX IF NOT EXISTS ix_art_sha ON artifacts(sha256);
CREATE INDEX IF NOT EXISTS ix_art_parent ON artifacts(parent_id);

CREATE TABLE IF NOT EXISTS analyses (
    sha256 TEXT NOT NULL,
    stage TEXT NOT NULL,
    cache_key TEXT NOT NULL,
    status TEXT NOT NULL,
    created REAL NOT NULL,
    duration REAL,
    result TEXT,
    error TEXT,
    PRIMARY KEY (sha256, stage, cache_key)
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT,
    ts REAL NOT NULL,
    level TEXT NOT NULL,
    stage TEXT NOT NULL,
    message TEXT NOT NULL,
    data TEXT
);
CREATE INDEX IF NOT EXISTS ix_evt_job ON events(job_id, id);

CREATE TABLE IF NOT EXISTS rule_candidates (
    id TEXT PRIMARY KEY,
    created REAL NOT NULL,
    sha256 TEXT,
    finding_id TEXT,
    rule_name TEXT NOT NULL,
    rule_text TEXT NOT NULL,
    generator TEXT NOT NULL,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 1,
    validation TEXT NOT NULL DEFAULT '{}',
    provenance TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS worker_stats (
    worker_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    started REAL NOT NULL,
    updated REAL NOT NULL,
    status TEXT NOT NULL,
    jobs_done INTEGER NOT NULL DEFAULT 0,
    launches INTEGER NOT NULL DEFAULT 0,
    peak_rss_mb REAL NOT NULL DEFAULT 0,
    current TEXT
);
"""


def new_id() -> str:
    return uuid.uuid4().hex[:16]


class Store:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._write_lock = threading.RLock()
        with self._write_lock:
            c = self.conn
            c.executescript(SCHEMA)
            c.execute("INSERT OR IGNORE INTO meta VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
            c.commit()

    # ---- connection handling -------------------------------------------
    @property
    def conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=30, check_same_thread=False)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=NORMAL")
            c.execute("PRAGMA foreign_keys=ON")
            self._local.conn = c
        return c

    def _exec(self, sql: str, args: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._write_lock:
            cur = self.conn.execute(sql, tuple(args))
            self.conn.commit()
            return cur

    def _q(self, sql: str, args: Iterable[Any] = ()) -> list[dict]:
        return [dict(r) for r in self.conn.execute(sql, tuple(args)).fetchall()]

    def _q1(self, sql: str, args: Iterable[Any] = ()) -> Optional[dict]:
        r = self.conn.execute(sql, tuple(args)).fetchone()
        return dict(r) if r else None

    def close(self) -> None:
        c = getattr(self._local, "conn", None)
        if c is not None:
            c.close()
            self._local.conn = None

    # ---- jobs ------------------------------------------------------------
    def create_job(self, input_path: str, input_name: str, mode: str, options: dict) -> str:
        jid = new_id()
        now = time.time()
        self._exec(
            "INSERT INTO jobs (id, created, updated, input_path, input_name, mode, options, status) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (jid, now, now, input_path, input_name, mode, json.dumps(options), "queued"),
        )
        return jid

    def update_job(self, job_id: str, **fields: Any) -> None:
        if not fields:
            return
        fields["updated"] = time.time()
        for k in ("stats", "options"):
            if k in fields and not isinstance(fields[k], str):
                fields[k] = json.dumps(fields[k])
        cols = ", ".join(f"{k}=?" for k in fields)
        self._exec(f"UPDATE jobs SET {cols} WHERE id=?", (*fields.values(), job_id))

    def get_job(self, job_id: str) -> Optional[dict]:
        j = self._q1("SELECT * FROM jobs WHERE id=?", (job_id,))
        if j:
            j["stats"] = json.loads(j["stats"] or "{}")
            j["options"] = json.loads(j["options"] or "{}")
        return j

    def list_jobs(self, limit: int = 50) -> list[dict]:
        rows = self._q("SELECT * FROM jobs ORDER BY created DESC LIMIT ?", (limit,))
        for j in rows:
            j["stats"] = json.loads(j["stats"] or "{}")
            j["options"] = json.loads(j["options"] or "{}")
        return rows

    # ---- blobs & artifacts ---------------------------------------------
    def upsert_blob(self, sha256: str, size: int, kind: str, description: str,
                    driver_like: bool, machine: Optional[str]) -> bool:
        """Insert a content blob. Returns True if it was newly seen."""
        cur = self._exec(
            "INSERT OR IGNORE INTO blobs (sha256, size, kind, description, driver_like, machine, first_seen) "
            "VALUES (?,?,?,?,?,?,?)",
            (sha256, size, kind, description, int(driver_like), machine, time.time()),
        )
        return cur.rowcount == 1

    def add_artifact(self, **a: Any) -> str:
        aid = a.pop("id", None) or new_id()
        a.setdefault("created", time.time())
        a["extension_mismatch"] = int(bool(a.get("extension_mismatch", False)))
        cols = ", ".join(["id", *a.keys()])
        qs = ", ".join("?" * (len(a) + 1))
        self._exec(f"INSERT INTO artifacts ({cols}) VALUES ({qs})", (aid, *a.values()))
        return aid

    def update_artifact(self, artifact_id: str, **fields: Any) -> None:
        if not fields:
            return
        cols = ", ".join(f"{k}=?" for k in fields)
        self._exec(f"UPDATE artifacts SET {cols} WHERE id=?", (*fields.values(), artifact_id))

    def get_artifact(self, artifact_id: str) -> Optional[dict]:
        return self._q1("SELECT * FROM artifacts WHERE id=?", (artifact_id,))

    def artifacts_for_job(self, job_id: str) -> list[dict]:
        return self._q("SELECT * FROM artifacts WHERE job_id=? ORDER BY depth, created", (job_id,))

    def first_artifact_for_sha(self, job_id: str, sha256: str) -> Optional[dict]:
        return self._q1(
            "SELECT * FROM artifacts WHERE job_id=? AND sha256=? AND duplicate_of IS NULL "
            "ORDER BY created LIMIT 1", (job_id, sha256))

    def parent_chain(self, artifact_id: str) -> list[dict]:
        """Return [root, ..., artifact] so callers can show full provenance."""
        chain: list[dict] = []
        cur = self.get_artifact(artifact_id)
        seen = set()
        while cur and cur["id"] not in seen:
            seen.add(cur["id"])
            chain.append(cur)
            cur = self.get_artifact(cur["parent_id"]) if cur["parent_id"] else None
        return list(reversed(chain))

    def origins_of(self, sha256: str) -> list[dict]:
        return self._q("SELECT * FROM artifacts WHERE sha256=? ORDER BY created", (sha256,))

    # ---- analysis cache ---------------------------------------------------
    def get_analysis(self, sha256: str, stage: str, cache_key: str) -> Optional[dict]:
        r = self._q1("SELECT * FROM analyses WHERE sha256=? AND stage=? AND cache_key=?",
                     (sha256, stage, cache_key))
        if r and r.get("result"):
            r["result"] = json.loads(r["result"])
        return r

    def put_analysis(self, sha256: str, stage: str, cache_key: str, status: str,
                     result: Any = None, error: Optional[str] = None,
                     duration: Optional[float] = None) -> None:
        self._exec(
            "INSERT OR REPLACE INTO analyses (sha256, stage, cache_key, status, created, duration, result, error) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (sha256, stage, cache_key, status, time.time(), duration,
             json.dumps(result, default=str) if result is not None else None, error),
        )

    def latest_analysis(self, sha256: str, stage: str) -> Optional[dict]:
        r = self._q1("SELECT * FROM analyses WHERE sha256=? AND stage=? AND status='ok' "
                     "ORDER BY created DESC LIMIT 1", (sha256, stage))
        if r and r.get("result"):
            r["result"] = json.loads(r["result"])
        return r

    # ---- events -----------------------------------------------------------
    def event(self, job_id: Optional[str], stage: str, message: str,
              level: str = "info", data: Any = None) -> None:
        self._exec(
            "INSERT INTO events (job_id, ts, level, stage, message, data) VALUES (?,?,?,?,?,?)",
            (job_id, time.time(), level, stage, message,
             json.dumps(data, default=str) if data is not None else None),
        )

    def events(self, job_id: str, after_id: int = 0, limit: int = 200) -> list[dict]:
        return self._q("SELECT * FROM events WHERE job_id=? AND id>? ORDER BY id LIMIT ?",
                       (job_id, after_id, limit))

    def recent_errors(self, limit: int = 20) -> list[dict]:
        return self._q("SELECT * FROM events WHERE level IN ('error','warning') ORDER BY id DESC LIMIT ?",
                       (limit,))

    # ---- rule candidates --------------------------------------------------
    def add_rule_candidate(self, **r: Any) -> str:
        rid = r.pop("id", None) or new_id()
        r.setdefault("created", time.time())
        for k in ("validation", "provenance"):
            if k in r and not isinstance(r[k], str):
                r[k] = json.dumps(r[k], default=str)
        cols = ", ".join(["id", *r.keys()])
        qs = ", ".join("?" * (len(r) + 1))
        self._exec(f"INSERT INTO rule_candidates ({cols}) VALUES ({qs})", (rid, *r.values()))
        return rid

    def update_rule_candidate(self, rid: str, **fields: Any) -> None:
        for k in ("validation", "provenance"):
            if k in fields and not isinstance(fields[k], str):
                fields[k] = json.dumps(fields[k], default=str)
        cols = ", ".join(f"{k}=?" for k in fields)
        self._exec(f"UPDATE rule_candidates SET {cols} WHERE id=?", (*fields.values(), rid))

    def list_rule_candidates(self, status: Optional[str] = None) -> list[dict]:
        if status:
            rows = self._q("SELECT * FROM rule_candidates WHERE status=? ORDER BY created DESC", (status,))
        else:
            rows = self._q("SELECT * FROM rule_candidates ORDER BY created DESC")
        for r in rows:
            r["validation"] = json.loads(r["validation"] or "{}")
            r["provenance"] = json.loads(r["provenance"] or "{}")
        return rows

    def get_rule_candidate(self, rid: str) -> Optional[dict]:
        r = self._q1("SELECT * FROM rule_candidates WHERE id=?", (rid,))
        if r:
            r["validation"] = json.loads(r["validation"] or "{}")
            r["provenance"] = json.loads(r["provenance"] or "{}")
        return r

    # ---- worker stats -----------------------------------------------------
    def worker_heartbeat(self, worker_id: str, kind: str, status: str, **fields: Any) -> None:
        now = time.time()
        existing = self._q1("SELECT worker_id FROM worker_stats WHERE worker_id=?", (worker_id,))
        if existing is None:
            self._exec("INSERT INTO worker_stats (worker_id, kind, started, updated, status) VALUES (?,?,?,?,?)",
                       (worker_id, kind, now, now, status))
        fields.update(status=status, updated=now)
        cols = ", ".join(f"{k}=?" for k in fields)
        self._exec(f"UPDATE worker_stats SET {cols} WHERE worker_id=?", (*fields.values(), worker_id))

    def workers(self) -> list[dict]:
        return self._q("SELECT * FROM worker_stats ORDER BY started DESC LIMIT 50")

    # ---- aggregate stats ----------------------------------------------------
    def dashboard_counts(self) -> dict:
        jobs = {r["status"]: r["n"] for r in self._q("SELECT status, COUNT(*) n FROM jobs GROUP BY status")}
        arts = self._q1("SELECT COUNT(*) n, COUNT(DISTINCT sha256) u FROM artifacts") or {"n": 0, "u": 0}
        drivers = self._q1("SELECT COUNT(DISTINCT sha256) n FROM artifacts WHERE relevance='driver'") or {"n": 0}
        return {"jobs": jobs, "artifacts": arts["n"], "unique_blobs": arts["u"],
                "driver_candidates": drivers["n"]}
