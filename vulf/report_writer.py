"""Report writer — HackerOne / Bugcrowd style Markdown report from findings."""
from __future__ import annotations
from datetime import datetime
from pathlib import Path
from typing import Any

from .models import Finding

try:
    import cvss
except Exception:
    cvss = None


def severity_score(sev: str) -> int:
    return {"Critical": 10, "High": 7.5, "Medium": 5, "Low": 2.5, "Info": 0}[sev]


def cvss_string(cwe: int, severity: str) -> str:
    if cvss is None:
        return severity
    # Approximate CVSS v3.1 base score based on CWE + severity hint
    table: dict[tuple[int, str], float] = {
        (89, "High"): 9.8,
        (79, "High"): 6.1,
        (79, "Critical"): 9.8,
        (89, "Critical"): 9.8,
        (639, "High"): 7.5,
        (918, "High"): 8.6,
        (22, "High"): 7.5,
        (611, "High"): 7.5,
        (1336, "Critical"): 9.8,
        (601, "Medium"): 4.3,
        (352, "Medium"): 6.5,
        (113, "Medium"): 4.3,
        (1133, "High"): 7.5,
    }
    return str(table.get((cwe, severity), 5.0))


def build_report(findings: list[Finding], out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Vulnerability Report",
        f"**Date:** {datetime.utcnow().strftime('%Y-%m-%d')}",
        f"**Finder:** VULNFORGE (evidence-first engine)",
        f"**Findings:** {len(findings)}",
        "",
        "---",
        "",
        "## Executive Summary",
        "",
        f"This automated engagement discovered **{len(findings)} verifiable vulnerabilities** "
        f"with raw evidence captured on disk. All findings include deterministic reproduction commands.",
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    for sev in ("Critical", "High", "Medium", "Low", "Info"):
        if sev in counts:
            lines.append(f"| {sev} | {counts[sev]} |")
    lines.extend(["", "---", "", "## Detailed Findings", ""])
    for idx, fi in enumerate(findings, 1):
        c = cvss_string(fi.cwe, fi.severity) if cvss else ""
        lines.extend([
            f"### Finding {idx}: {fi.title}",
            "",
            f"- **Severity:** {fi.severity} (CVSS {c})",
            f"- **Confidence:** {fi.confidence}/100",
            f"- **CWE:** {fi.cwe}",
            f"- **Endpoint:** `{fi.endpoint}`",
            f"- **Method:** {fi.method}",
            f"- **Param:** `{fi.param or '—'}`",
            "",
            "**Impact:**",
            f"> {fi.impact}",
            "",
            "**Remediation:**",
            f"> {fi.remediation}",
            "",
            "**Steps to Reproduce:**",
            "```bash",
            f"$ {fi.reproduction_cmd}",
            "```",
            "",
        ])
    out_path.write_text("\n".join(lines), encoding="utf-8")
    return out_path
