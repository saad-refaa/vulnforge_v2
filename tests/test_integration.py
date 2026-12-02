"""End-to-end integration test: run VULNFORGE against a real local Flask lab."""
import asyncio
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _run_test():
    """Synchronous wrapper for the async lab integration test."""
    async def inner():
        import httpx
        # Lab server should already be running on 9900
        r = httpx.get("http://127.0.0.1:9900/health", timeout=3)
        assert r.status_code == 200, f"lab not reachable: {r.status_code}"

        from vulf.models import ScopeConfig
        from vulf.engine import Engine

        cfg = ScopeConfig(
            target="http://127.0.0.1:9900",
            in_scope=[{"kind": "domain", "pattern": "127.0.0.1"}],
            max_requests=300,
            safe_mode=True,
        )
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            engine = Engine(target="http://127.0.0.1:9900", cfg=cfg, out_dir=Path(td), profile="web")
            findings = await engine.run()

            findings_file = Path(td) / "findings.jsonl"
            candidates_file = Path(td) / "candidates.jsonl"
            report_file = Path(td) / "report.md"
            assert findings_file.exists(), "findings.jsonl not created"
            assert candidates_file.exists(), "candidates.jsonl not created"
            assert report_file.exists(), "report.md not created"

            lines = findings_file.read_text(encoding="utf-8").strip().splitlines()
            classes = set()
            if lines:
                classes = {json.loads(l)["class_name"] for l in lines if l.strip()}
            print(f"[PASS] integration: {len(lines)} findings, classes={classes}")
            return len(lines), classes

    return asyncio.run(inner())


if __name__ == "__main__":
    count, classes = _run_test()
    raise SystemExit(0)
