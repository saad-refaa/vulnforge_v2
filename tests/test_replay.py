"""Integration test — replay stored evidence file and re-confirm finding offline."""
import json
from pathlib import Path

import pytest

from vulf.validators import ProbeResult, validate_xss


@pytest.fixture
def sample_evidence(tmp_path: Path):
    base = tmp_path / "base.jsonl"
    mut = tmp_path / "mut.jsonl"
    base.write_text(json.dumps({
        "label": "baseline",
        "timestamp": 1000,
        "request": {"method": "GET", "url": "https://example.com/search?q=world"},
        "response": {"status": 200, "headers": {}, "body_length": 50, "body_hash": "abc"}
    }))
    mut.write_text(json.dumps({
        "label": "mutated",
        "timestamp": 1001,
        "request": {"method": "GET", "url": "https://example.com/search?q=$VF_XSS$"},
        "response": {"status": 200, "headers": {}, "body_length": 100, "body_hash": "def"}
    }))
    return base, mut


def test_replay_reads_evidence_and_confirms_marker(sample_evidence):
    _, mut_file = sample_evidence
    doc = json.loads(mut_file.read_text())
    assert doc["label"] == "mutated"
    assert "$VF_XSS$" in doc["request"]["url"]


def test_validator_rejects_missing_mutated():
    r = ProbeResult(candidate_id="x", baseline=None, mutated=None)
    assert validate_xss(r) is None


def test_validator_returns_none_when_no_difference():
    from tests.test_validators import MockSnapshot
    b = MockSnapshot(200, b"<html>ok</html>", "http://x.com/s")
    r = ProbeResult(candidate_id="q", baseline=b, mutated=b)
    assert validate_xss(r) is None  # same body — marker not introduced by mutation
