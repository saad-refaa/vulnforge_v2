from __future__ import annotations
"""
Main CLI entrypoint for VULNFORGE using Typer.
Usage examples:
    vulf --target https://example.com --profile web --scope scope.yaml --out ./runs
    vulf --target https://example.com --profile api --skills all --resume --out ./runs
"""
import sys
from pathlib import Path

import typer
import yaml

from ._version import __version__
from .engine import Engine
from .models import ScopeConfig
from .reasoner import DummyReasoner

app = typer.Typer(help="VULNFORGE — evidence-first vulnerability discovery engine.")


@app.callback()
def _meta(verbose: bool = typer.Option(False, "--verbose", "-v")):
    import logging
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(level=level, format="%(asctime)s %(levelname)s %(message)s")


@app.command()
def run(
    target: str = typer.Option(..., help="Target URL/domain/repo to scan."),
    profile: str = typer.Option("web", help="Scan profile: web | api | mobile | cloud | source"),
    scope: str = typer.Option(..., help="Path to scope.yaml file."),
    skills: str = typer.Option("all", help="Skills profile: all or comma-separated list (currently unused — all installed skill modules are loaded automatically)."),
    out: str = typer.Option("./runs", help="Output directory root."),
    resume: bool = typer.Option(False, "--resume", "-r", help="Resume previous run instead of fresh start."),
    destructive: bool = typer.Option(False, "--destructive", help="Allow destructive payloads (DROP tables, DELETE records) — DANGEROUS."),
    max_req: int | None = typer.Option(None, help="Hard budget on outbound HTTP requests."),
):
    scope_path = Path(scope)
    if not scope_path.exists():
        typer.echo(f"[ERROR] Scope file not found: {scope_path}", err=True)
        raise SystemExit(1)
    with scope_path.open(encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    cfg = ScopeConfig(**raw, target=target, max_requests=max_req or 5000)
    run_dir = Path(out).expanduser().resolve()
    engine = Engine(
        target=target,
        cfg=cfg,
        out_dir=run_dir,
        resume=resume,
        destructive=destructive,
        profile=profile,
        reasoner=DummyReasoner(),
    )

    import asyncio
    findings = asyncio.run(engine.run())
    typer.echo(f"\n[SUMMARY] {len(findings)} findings written to {engine.run_dir}")
    if findings:
        typer.echo("Finding IDs:")
        for fi in findings:
            typer.echo(f"  - [{fi.severity}] {fi.id}: {fi.title}")
    raise SystemExit(0 if not findings else 0)  # always exit 0; use findings count downstream


@app.command()
def replay(evidence_file: str = typer.Option(..., help="Path to a baseline/mutated JSONL evidence file."),):
    import json
    from pathlib import Path
    p = Path(evidence_file)
    if not p.exists():
        typer.echo(f"Not found: {p}", err=True)
        raise SystemExit(1)
    doc = json.loads(p.read_text(encoding="utf-8"))
    typer.echo(json.dumps(doc, indent=2))
    typer.echo(f"\nReplay this request manually to confirm: curl -v '{doc.get('request', {}).get('url', '')}'")


@app.command()
def diff(a: str = typer.Option(..., help="Baseline evidence file."), b: str = typer.Option(..., help="Mutated evidence file.")):
    import difflib, json
    pa, pb = Path(a), Path(b)
    da, db = json.loads(pa.read_text()), json.loads(pb.read_text())
    lines_a = da.get("response", {}).get("body_preview", "").splitlines()
    lines_b = db.get("response", {}).get("body_preview", "").splitlines()
    for line in difflib.unified_diff(lines_a, lines_b, fromfile=a, tofile=b, lineterm=''):
        print(line)


if __name__ == "__main__":
    app()
