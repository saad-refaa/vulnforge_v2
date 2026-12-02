"""
Evidence storage — write raw request/response pairs as JSONL files.
Each probe writes baseline + mutated evidence so a human can replay offline.
"""
from __future__ import annotations
import json
import time
from dataclasses import dataclass
from pathlib import Path

from .models import EvidenceRef


@dataclass
class EvidenceStore:
    root: Path

    def __post_init__(self):
        self.root.mkdir(parents=True, exist_ok=True)

    def save(self, kind: str, fp: str, body: dict) -> Path:
        ts = int(time.time())
        fname = f"{ts}_{kind}_{fp[:60]}.jsonl"
        path = self.root / fname
        path.write_text(json.dumps(body, ensure_ascii=False, indent=2), encoding="utf-8")
        return path

    def find_latest(self, kind: str) -> Path | None:
        matches = sorted(self.root.glob(f"*_{kind}_*.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)
        return matches[0] if matches else None
