"""
Deduplication store — SQLite-backed candidate + finding tables with dedup hash index.
Supports resume: already-seen hashes are skipped on re-run.
"""
from __future__ import annotations
import json
import sqlite3
import time
from pathlib import Path

from .models import Candidate, Finding


class DedupStore:
    def __init__(self, db_path: Path):
        self._db = db_path
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path)
        self._conn.execute("""
            CREATE TABLE IF NOT EXISTS seen_hashes (
                hash TEXT PRIMARY KEY,
                kind TEXT NOT NULL CHECK(kind IN ('candidate','finding')),
                ts REAL NOT NULL
            )
        """)
        self._conn.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY,
                line TEXT NOT NULL,
                created_at REAL NOT NULL
            )
        """)
        self._conn.execute("""
            CREATE TABLE IF NOT EXISTS candidates (
                id TEXT PRIMARY KEY,
                line TEXT NOT NULL,
                created_at REAL NOT NULL
            )
        """)
        self._conn.commit()

    def is_seen(self, dh: str, kind: str = "candidate") -> bool:
        cur = self._conn.execute("SELECT 1 FROM seen_hashes WHERE hash=? AND kind=?", (dh, kind))
        return cur.fetchone() is not None

    def mark_seen(self, dh: str, kind: str) -> None:
        if self.is_seen(dh, kind):
            return
        self._conn.execute(
            "INSERT INTO seen_hashes (hash, kind, ts) VALUES (?, ?, ?)",
            (dh, kind, time.time()),
        )
        self._conn.commit()

    def insert_candidate(self, c: Candidate) -> None:
        self.mark_seen(c.dedup_hash(), "candidate")
        self._conn.execute(
            "INSERT OR IGNORE INTO candidates (id, line, created_at) VALUES (?, ?, ?)",
            (c.id, c.to_jsonl_line(), c.timestamp),
        )
        self._conn.commit()

    def insert_finding(self, f: Finding) -> None:
        self.mark_seen(f.dedup_hash(), "finding")
        self._conn.execute(
            "INSERT OR IGNORE INTO findings (id, line, created_at) VALUES (?, ?, ?)",
            (f.id, f.to_jsonl_line(), f.timestamp),
        )
        self._conn.commit()

    def load_existing_findings(self) -> list[Finding]:
        rows = self._conn.execute("SELECT line FROM findings ORDER BY created_at").fetchall()
        return [Finding.model_validate_json(r[0]) for r in rows]

    def close(self) -> None:
        self._conn.close()
