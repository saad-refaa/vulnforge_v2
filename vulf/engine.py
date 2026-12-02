"""
Main VULNFORGE engine — orchestrates scope guard, discovery, mutation testing,
validation, deduplication, and reporting. All evidence flows through here.
"""
from __future__ import annotations
import asyncio
import logging
import time
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

import yaml
from rich.console import Console
from rich.table import Table

from .crawler import crawl_initial, DiscoveredEndpoint
from .dedup import DedupStore
from .models import AuthRole, Candidate, Finding, ScopeConfig
from .mutations import generate_candidates
from .reasoner import BaseReasoner
from .report_writer import build_report
from .scope_guard import OutOfScopeError, check_scope
from .transport import ResponseSnapshot, build_transport, BudgetExceeded

console = Console()
log = logging.getLogger("vulf")


class Engine:
    def __init__(
        self,
        target: str,
        cfg: ScopeConfig,
        out_dir: Path,
        *,
        resume: bool = False,
        destructive: bool = False,
        profile: str = "web",
        reasoner: BaseReasoner | None = None,
        max_concurrent: int = 10,
    ):
        self.target = target
        self.cfg = cfg
        self.out_dir = out_dir
        self.resume = resume
        self.destructive = destructive
        self.profile = profile
        self.reasoner = reasoner or None
        self.max_concurrent = max_concurrent
        self._start_ts = datetime.utcnow().isoformat(timespec="seconds").replace(":", "-")
        self.run_dir = out_dir / self._start_ts
        self.dedup = DedupStore(self.run_dir / "state.db")
        self.findings: list[Finding] = []
        self.candidates: list[Candidate] = []
        self.stats = {"requests": 0, "rejected_oos": 0, "candidates": 0, "findings": 0, "errors": 0}

    async def run(self) -> list[Finding]:
        console.rule("[bold cyan]VULNFORGE")
        log.info("Starting vulf run: %s scope=%s profile=%s", self.target, self.cfg.in_scope, self.profile)
        transport = build_transport(
            target_base=self.target.rstrip("/"),
            session_dir=self.run_dir,
            rate_limit=(self.cfg.rate_limit.requests_per_second, self.cfg.rate_limit.burst),
            max_requests=self.cfg.max_requests,
        )
        try:
            # Phase A: discover endpoints
            discovered = await self._discover(transport)
            console.print(f"[blue]Discovered {len(discovered)} endpoints for testing.")
            # Phase B: per-class probe + validate
            console.print("[blue]Phase B: running probe tasks...")
            await self._test_all(transport, discovered)
            console.print(f"[blue]Phase B done. findings={len(self.findings)} candidates={len(self.candidates)}")
            # Phase C: report
            console.print("[blue]Phase C: writing outputs...")
            await self._write_outputs(transport)
            console.print("[blue]Phase C done.")
        finally:
            console.print("[blue]Running cleanup...")
            await transport.client.aclose()
            self.dedup.close()
            console.print("[blue]Cleanup done.")
        return self.findings

    async def _discover(self, transport) -> list[DiscoveredEndpoint]:
        if self.profile == "source":
            # repo scan profile — skip network discovery, user should pass repo path via target
            return []
        return crawl_initial(self.target, depth=1, max_urls=min(150, self.cfg.max_requests // 2))

    async def _test_all(self, transport, discovered: list[DiscoveredEndpoint]) -> None:
        """Main scanning loop over discovered endpoints."""
        tasks = []
        for ep in discovered:
            params = [p for p in ep.param_positions if p != "path"]
            if not params and "?" in ep.url:
                from urllib.parse import parse_qs
                q = parse_qs(ep.parsed.query)
                params = list(q.keys())
            # Also test with no explicit param (URL-only fuzzing for SSRF/host header etc.)
            targets = [(ep.url, None)] if not params else [(ep.url, p) for p in params]
            for url, param in targets:
                for klass in self._klass_for_profile():
                    for mut in generate_candidates(url, param, klass, role=None, destructive=self.destructive):
                        tasks.append((url, mut, ep))
        console.print(f"[blue]Built {len(tasks)} probe tasks ({self.max_concurrent} concurrent)")
        # Run with concurrency cap and per-task timeout
        sem = asyncio.Semaphore(self.max_concurrent)
        TIMEOUT = 15.0  # seconds per task
        async def _run_one(task: tuple) -> None:
            async with sem:
                try:
                    await asyncio.wait_for(
                        self._run_one_internal(transport, task),
                        timeout=TIMEOUT,
                    )
                except asyncio.TimeoutError:
                    log.warning("Task timed out after %ss", TIMEOUT)
                    self.stats["errors"] += 1
        await asyncio.gather(*[_run_one(t) for t in tasks], return_exceptions=True)
        console.print(f"[blue]Phase B done. findings={len(self.findings)} candidates={len(self.candidates)} errors={self.stats['errors']}")

    def _klass_for_profile(self) -> list[str]:
        mapping = {
            "web": ["xss", "open_redirect", "host_header_injection", "csrf", "cache_poisoning"],
            "api": ["sqli", "ssti", "idor", "xxe", "nosqli"],
            "mobile": ["jwt-crypto", "deep-link", "intent-injection"],
            "cloud": ["ssrf", "cloud-misconfig", "subdomain-takeover"],
            "source": ["secret-leak", "sensitive-file-exposure"],
            "full": ["xss", "open_redirect", "host_header_injection", "csrf", "cache_poisoning",
                     "sqli", "ssti", "idor", "xxe", "nosqli", "ssrf", "lfi"],
        }
        return mapping.get(self.profile, ["xss", "sqli", "ssti", "ssrf", "idor", "lfi", "xxe", "open_redirect"])

    async def _run_one_internal(self, transport, item: tuple) -> None:
        url, mut, ep = item
        klass = mut["klass"]
        payload = mut.get("payload", "")
        param = mut.get("param")
        extra_headers = mut.get("extra_headers", {})
        candidate_id = mut.get("candidate_id") or f"{klass}_{param}_{payload[:30]}"

        # Scope guard (required chokepoint)
        try:
            ok, role_name, role_obj = check_scope(self.cfg, ep.parsed.hostname or "", ep.parsed.path, role="anonymous")
            if not ok:
                self.stats["rejected_oos"] += 1
                return
        except OutOfScopeError as exc:
            console.print(f"[red]OOS reject {exc}")
            self.stats["rejected_oos"] += 1
            return

        try:
            # Baseline request
            baseline = await transport.request("GET", url, role=role_obj, evidence_label=f"{klass}_baseline")
            self.stats["requests"] += 1
            # Mutated request (use the mutation's own URL, not the baseline URL)
            req_kwargs = {"evidence_label": f"{klass}_mutated"}
            if extra_headers:
                req_kwargs["headers"] = extra_headers
            mutated_url = mut.get("url") or url
            mutated = await transport.request("GET", mutated_url, role=role_obj, **req_kwargs)
            self.stats["requests"] += 1
        except BudgetExceeded:
            console.print("[yellow]Budget exhausted, stopping.")
            raise
        except Exception as exc:
            self.stats["errors"] += 1
            log.debug("Request failed %s: %s", url, exc)
            return

        from .validators import ProbeResult, VALIDATORS
        result = ProbeResult(candidate_id=candidate_id, baseline=baseline, mutated=mutated)
        validator_fn = getattr(__import__("vulf.validators", fromlist=["validate_" + klass]), "validate_" + klass, None)
        if callable(validator_fn):
            finding = validator_fn(result)
            if finding:
                log.info("FINDING %s: %s conf=%s", klass, finding.title, finding.confidence)
                finding.skills_used.append(klass)
                # Per-endpoint-class dedup: use BASELINE endpoint (no payload pollution)
                dedup_ep = url.split("?")[0]  # baseline path without query
                key = (dedup_ep, klass)
                existing = next((f for f in self.findings if f.endpoint.split("?")[0] == dedup_ep and f.class_name == klass), None)
                if existing is None or finding.confidence > existing.confidence:
                    if existing is not None:
                        self.findings.remove(existing)
                    self.findings.append(finding)
                    self.dedup.insert_finding(finding)
                    self.stats["findings"] += 1
                else:
                    self.stats["findings_deduped"] += 1
            else:
                cand = Candidate(
                    title=f"{klass} candidate on {param}",
                    class_name=klass,
                    cwe=0,
                    host=ep.host,
                    endpoint=url,
                    method="GET",
                    param=param,
                    roles=[role_name or ""],
                    request=result.mutated.request_record.url if result.mutated else url,
                    response_snippet=result.mutated.text_snippet[:400] if result.mutated else "",
                    evidence_files=[],
                    validator=validator_fn.__name__ if validator_fn else klass,
                    confidence=0,
                )
                self.candidates.append(cand)
                self.dedup.insert_candidate(cand)
                self.stats["candidates"] += 1
        log.debug("Tested %s k=%s conf=%s", url, klass, getattr(result, 'confidence', ''))

    async def _write_outputs(self, transport) -> None:
        import sys as _sys
        _print = lambda m: (print(m, flush=True), _sys.stdout.flush())
        _print("[WRITE] Starting _write_outputs")
        self.run_dir.mkdir(parents=True, exist_ok=True)
        _print(f"[WRITE] run_dir={self.run_dir}")
        findings_path = self.run_dir / "findings.jsonl"
        candidates_path = self.run_dir / "candidates.jsonl"
        coverage_path = self.run_dir / "coverage.md"
        requests_log = self.run_dir / "requests.count"
        log_path = self.run_dir / "run.log"

        _print(f"[WRITE] Writing {len(self.findings)} findings, {len(self.candidates)} candidates")
        with findings_path.open("w", encoding="utf-8") as f:
            for fi in self.findings:
                f.write(fi.to_jsonl_line() + "\n")
        with candidates_path.open("w", encoding="utf-8") as f:
            for ca in self.candidates:
                f.write(ca.to_jsonl_line() + "\n")
        with requests_log.open("w", encoding="utf-8") as f:
            f.write(str(self.stats["requests"]))
        with log_path.open("w", encoding="utf-8") as f:
            f.write(f"Requests sent: {self.stats['requests']}\n")
            f.write(f"Findings: {self.stats['findings']}\n")
            f.write(f"Candidates: {self.stats['candidates']}\n")
            f.write(f"Out-of-scope rejections: {self.stats['rejected_oos']}\n")
            f.write(f"Errors: {self.stats['errors']}\n")
        with coverage_path.open("w", encoding="utf-8") as f:
            _print("[WRITE] Computing coverage crawl...")
            f.write("# VULNFORGE Coverage Report\n\n")
            f.write(f"**Target:** {self.target}\n**Profile:** {self.profile}\n**Run time:** {datetime.utcnow().isoformat()}\n\n")
            f.write("## Findings by class\n\n| class | count |\n|---|---|\n")
            cls_count: dict[str, int] = {}
            for fi in self.findings:
                cls_count[fi.class_name] = cls_count.get(fi.class_name, 0) + 1
            for cls, cnt in sorted(cls_count.items(), key=lambda x: -x[1]):
                f.write(f"| {cls} | {cnt} |\n")
            f.write("\n## Endpoints tested\n")
            crawled = crawl_initial(self.target, depth=1, max_urls=9999)
            f.write(f"- total URLs crawled: {len(set(d.url for d in crawled))}\n")
        _print("[WRITE] Calling build_report...")
        build_report(self.findings, self.run_dir / "report.md")
        _print("[WRITE] Done writing outputs")
        console.print(f"\n[bold green]Done. {self.stats['findings']} findings, {self.stats['candidates']} candidates written to {self.run_dir}")
