"""Tests for CLI behaviour: --help, --resume, scope violations."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_vulf_help_exits_zero():
    result = subprocess.run(
        [sys.executable, "-m", "vulf", "--help"],
        capture_output=True, text=True, cwd=ROOT,
    )
    assert result.returncode == 0
    assert "VULNFORGE" in result.stdout or "evidence-first" in result.stdout.lower()


def test_vulf_run_missing_scope_exits_nonzero(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "vulf", "run",
         "--target", "http://example.com",
         "--profile", "web",
         "--scope", str(tmp_path / "missing.yaml"),
         "--out", str(tmp_path / "out")],
        capture_output=True, text=True, cwd=ROOT,
    )
    assert result.returncode != 0
    assert "not found" in result.stderr.lower() or "error" in result.stderr.lower()


def test_replay_on_nonexistent_file(tmp_path):
    fake = tmp_path / "nope.jsonl"
    result = subprocess.run(
        [sys.executable, "-m", "vulf", "replay", "--evidence-file", str(fake)],
        capture_output=True, text=True, cwd=ROOT,
    )
    assert result.returncode != 0
