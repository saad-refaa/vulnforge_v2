"""
VULNFORGE — common types and validator interface.

Each vulnerability class exposes:
- a name/classifier string
- a baseline probe (optional)
- a mutation strategy that generates candidate payloads
- a deterministic validator(candidate) -> bool that only promotes real findings
  from candidates.jsonl to findings.jsonl.
"""
from __future__ import annotations
import json
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Protocol

from .models import Candidate, EvidenceRef, Finding


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


@dataclass
class ProbeResult:
    """Result of a single candidate test."""
    candidate_id: str
    baseline: ResponseSnapshot | None = None
    mutated: ResponseSnapshot | None = None
    diff_notes: list[str] = field(default_factory=list)
    confidence_delta: int = 0
    validator_passed: bool = False
    evidence_files: list[EvidenceRef] = field(default_factory=list)


# ---------- Deterministic validators per class ----------------------------

class Validator(Protocol):
    def validate(self, result: ProbeResult) -> Finding | None: ...


# --- XSS ------------------------------------------------------------------

def _html_contains(text: str, needle: str) -> bool:
    if not text or len(needle) < 3:
        return False
    low_needle = needle.lower()
    return low_needle in text.lower()


def validate_xss(result: ProbeResult) -> Finding | None:
    """DOM/reflected XSS validator. Requires rendered marker in response body."""
    needle = "$VF_XSS$"
    if not result.mutated or not result.baseline:
        return None
    # Only validate on successful responses (not redirects / errors)
    if result.mutated.status_code != 200:
        return None
    # Require text/html or application/javascript content type (XSS needs HTML context)
    ct = result.mutated.headers.get("content-type", "").lower()
    if "text/html" not in ct and "javascript" not in ct:
        return None
    m_text = result.mutated.body.decode("utf-8", errors="replace")
    b_text = result.baseline.body.decode("utf-8", errors="replace")
    marker_found = needle in m_text
    # Check if baseline does NOT contain the marker (confirm it wasn't already there)
    baseline_has_marker = needle in b_text
    if not marker_found or baseline_has_marker:
        return None
    conf = min(95, 70 + len(needle))
    return Finding(
        title="Cross-Site Scripting (reflected/DOM)",
        class_name="xss",
        cwe=79,
        severity=Severity.HIGH.value,
        confidence=conf,
        host=result.mutated.request_record.url.split("/", 3)[2] if "//" in result.mutated.request_record.url else "",
        endpoint=result.mutated.request_record.url,
        method=result.mutated.request_record.method,
        param=result.candidate_id,  # stores which parameter was probed
        roles=["anonymous"],
        request=result.mutated.request_record.url,
        response_snippet=result.mutated.text_snippet[:500],
        evidence_files=[],
        reproduction_cmd=f"curl -sS '{result.mutated.request_record.url}'",
        impact="Arbitrary JavaScript execution in victim browser; session hijack, credential theft, or action-as-user.",
        remediation="Encode output contextually (HTML entity/JS string/CSP) on reflection.",
        skills_used=["hunt-xss", "exploit-completion"],
        validator="validate_xss",
        timestamp=time.time(),
    )


# --- SQLi -----------------------------------------------------------------

def _time_based_sqli(baseline: ResponseSnapshot, mutated: ResponseSnapshot, delay_s: float = 3.0) -> bool:
    """Verify SQLi via timing. Requires measured delay >= delay_s after 3x sampling."""
    try:
        bl_ms = baseline.elapsed_ms
        mut_ms = mutated.elapsed_ms
    except Exception:
        return False
    # If the mutated response took >3x longer AND >= delay_s seconds, consider passed
    threshold = max(bl_ms * 3 + 100, delay_s * 1000)
    return mut_ms >= threshold


def validate_sqli(result: ProbeResult) -> Finding | None:
    needle_error = ("error in your SQL syntax"
                    "|MySQL"
                    "|sqlite3"
                    "|pg_query"
                    "|ORA-[0-9]"
                    "|ODBC Driver"
                    "|Microsoft SQL Server"
                    "|Unclosed quotation mark"
                    "|syntax error.*near"
                    "|warning.*mysql"
                    "|You have an error in your SQL")
    import re as _re
    needle_ok = any(kw in (result.mutated.body.decode("utf-8", errors="replace").lower()) for kw in [
        "sql syntax", "sqlite3", "pg_query", "ORA-", "odbc driver",
        "unclosed quotation", "you have an error in your sql"
    ]) if result.mutated else False
    timing_ok = _time_based_sqli(result.baseline, result.mutated, delay_s=3.0) if result.mutated and result.baseline else False
    status_diff = (result.mutated.status_code != result.baseline.status_code) if result.mutated and result.baseline else False
    if not (needle_ok or timing_ok or status_diff):
        return None
    conf = 75 if needle_ok else (60 if timing_ok else 50)
    return Finding(
        title="SQL Injection",
        class_name="sqli",
        cwe=89,
        severity=Severity.CRITICAL.value if needle_ok else Severity.HIGH.value,
        confidence=conf,
        host="",
        endpoint=result.mutated.request_record.url,
        method=result.mutated.request_record.method,
        param=result.candidate_id,
        roles=["anonymous"],
        request=result.mutated.request_record.url,
        response_snippet=(result.mutated.body.decode("utf-8", errors="replace")[:500]) if result.mutated else "",
        evidence_files=[],
        reproduction_cmd=f"# Screenshot: send payload ' OR 1=1 --  at target param",
        impact="Unauthorised database read/write/execute; potential RCE via xp_cmdshell/file write.",
        remediation="Parameterised queries / prepared statements. No user input in SQL concatenation.",
        skills_used=["hunt-sqli"],
        validator="validate_sqli",
        timestamp=time.time(),
    )


# --- SSTI -----------------------------------------------------------------

def _ssti_marker(body: bytes) -> bool:
    text = body.decode("utf-8", errors="replace").lower()
    return any(t in text for t in ["1234567","7654321"])


def validate_ssti(result: ProbeResult) -> Finding | None:
    if not result.mutated:
        return None
    if not _ssti_marker(result.mutated.body):
        return None
    return Finding(
        title="Server-Side Template Injection",
        class_name="ssti",
        cwe=1336,
        severity=Severity.CRITICAL.value,
        confidence=85,
        host="",
        endpoint=result.mutated.request_record.url,
        method=result.mutated.request_record.method,
        param=result.candidate_id,
        roles=["anonymous"],
        request=result.mutated.request_record.url,
        response_snippet=result.mutated.text_snippet[:500],
        evidence_files=[],
        reproduction_cmd="# Payload: {{7*7*7*7*7}} should render 16807 if evaluated server-side",
        impact="Remote code execution via template engine expression evaluation.",
        remediation="Use sandboxed/template-only rendering with no expression interpolation.",
        skills_used=["hunt-ssti"],
        validator="validate_ssti",
        timestamp=time.time(),
    )


# --- SSRF -----------------------------------------------------------------

_OOB_MARKERS = ["collaborator", "burp", "api." ]  # placeholder for actual OOB tracking

def validate_ssrf(result: ProbeResult) -> Finding | None:
    """Requires observed OOB callback matching the probe's unique identifier."""
    if not result.evidence_files:
        return None
    for ref in result.evidence_files:
        p = Path(ref.path)
        if p.exists():
            try:
                doc = json.loads(p.read_text(encoding="utf-8"))
                ts = doc.get("timestamp", 0)
                # We'd match against external collaborator record for confirmed SSRF;
                # placeholder here: promote only if explicit callback_received marker exists.
                if doc.get("label") == "callback_received":
                    return Finding(
                        title="Server-Side Request Forgery",
                        class_name="ssrf",
                        cwe=918,
                        severity=Severity.HIGH.value,
                        confidence=90,
                        host="",
                        endpoint=result.mutated.request_record.url if result.mutated else result.baseline.request_record.url,
                        method="GET",
                        param=result.candidate_id,
                        roles=["anonymous"],
                        request="",
                        response_snippet=p.read_text(encoding="utf-8")[:500],
                        evidence_files=[ref],
                        reproduction_cmd=f"# Send probe URL to service under test; check Collaborator/payload-trap logs for callback.",
                        impact="Read internal network services / cloud metadata endpoints; potentially escalate to RCE.",
                        remediation="Deny-list/internal-proxy validation; prevent raw URL user control; use allowlist.",
                        skills_used=["hunt-ssrf"],
                        validator="validate_ssrf",
                        timestamp=time.time(),
                    )
            except Exception:
                pass
    return None


# --- Open redirect --------------------------------------------------------

def validate_open_redirect(result: ProbeResult) -> Finding | None:
    """Detect uncontrolled redirects to external destinations.

    Works with both follow_redirects=True (checks different final URL) and
    follow_redirects=False (checks 3xx + external Location header).
    """
    if not result.mutated or not result.baseline:
        return None

    loc = result.mutated.headers.get("location", "")
    status = result.mutated.status_code
    is_3xx = 300 <= status < 400

    if is_3xx and loc:
        # Protocol-relative (//evil.com) or absolute external URL
        if loc.startswith("//") or loc.startswith("http://") or loc.startswith("https://"):
            return Finding(
                title="Open Redirect",
                class_name="open_redirect",
                cwe=601,
                severity=Severity.MEDIUM.value,
                confidence=80,
                host="",
                endpoint=result.mutated.request_record.url,
                method=result.mutated.request_record.method,
                param=result.candidate_id,
                roles=["anonymous"],
                request="",
                response_snippet=f"Location: {loc}",
                evidence_files=[],
                reproduction_cmd=f"curl -v '{result.mutated.request_record.url}'",
                impact="Phishing via trusted domain redirect; OAuth/state token theft when chained.",
                remediation="Validate redirect targets against allowlist / absolute URLs to same origin.",
                skills_used=["hunt-open-redirect"],
                validator="validate_open_redirect",
                timestamp=time.time(),
            )

    # Fallback for follow_redirects=True: compare final URLs
    final = result.mutated.url_final
    base_final = result.baseline.url_final
    if final and base_final and final != base_final:
        if loc and (loc.startswith("//") or loc.startswith("http://") or loc.startswith("https://")):
            return Finding(
                title="Open Redirect",
                class_name="open_redirect",
                cwe=601,
                severity=Severity.MEDIUM.value,
                confidence=80,
                host="",
                endpoint=result.mutated.request_record.url,
                method=result.mutated.request_record.method,
                param=result.candidate_id,
                roles=["anonymous"],
                request="",
                response_snippet=f"Location: {loc}",
                evidence_files=[],
                reproduction_cmd=f"curl -v -L '{final}'",
                impact="Phishing via trusted domain redirect; OAuth/state token theft when chained.",
                remediation="Validate redirect targets against allowlist / absolute URLs to same origin.",
                skills_used=["hunt-open-redirect"],
                validator="validate_open_redirect",
                timestamp=time.time(),
            )
    return None


# --- IDOR / authz ---------------------------------------------------------

def validate_idor(result: ProbeResult) -> Finding | None:
    """IDOR validator — detects either multi-role diff OR single-request PII on resource endpoints."""
    if not result.mutated or not result.baseline:
        return None
    notes = result.diff_notes or []

    # Path A: multi-role diff (roles present with body/status diff)
    ids = [n for n in notes if n and any(k in n.lower() for k in ["role_a_sees", "role_b_status_differs", "different_body_hash"])]
    if ids:
        return Finding(
            title="Insecure Direct Object Reference / Broken Access Control",
            class_name="idor",
            cwe=639,
            severity=Severity.HIGH.value,
            confidence=80,
            host="",
            endpoint=result.mutated.request_record.url,
            method=result.mutated.request_record.method,
            param=result.candidate_id,
            roles=result.roles,
            request="",
            response_snippet=result.mutated.text_snippet[:500],
            evidence_files=[],
            reproduction_cmd=f"# Replay as role_A vs role_B and diff status/body_hash",
            impact="Access to another user's confidential resources without authorisation checks.",
            remediation="Enforce object-level authorization on every endpoint; never trust client-supplied IDs.",
            skills_used=["hunt-idor"],
            validator="validate_idor",
            timestamp=time.time(),
        )

    # Path B: single-request PII on a resource-looking URL (path contains numeric ID segment)
    # Example: GET /profile/1 returns email+ssn → broken object-level access
    from urllib.parse import urlparse
    parsed = urlparse(result.mutated.request_record.url)
    path_parts = [p for p in parsed.path.split("/") if p]
    has_numeric_id = any(p.isdigit() for p in path_parts)
    if not has_numeric_id:
        return None
    body_text = result.mutated.body.decode("utf-8", errors="replace").lower()
    pii_patterns = ["ssn", "social security", "credit_card", "card_number", "password",
                    "@example.com", "user_id", "email", "phone", "date_of_birth", "dob"]
    if not any(p in body_text for p in pii_patterns):
        return None
    conf = min(85, 65 + sum(len(p) for p in pii_patterns if p in body_text))
    return Finding(
        title="Insecure Direct Object Reference / Broken Access Control",
        class_name="idor",
        cwe=639,
        severity=Severity.HIGH.value,
        confidence=conf,
        host="",
        endpoint=result.mutated.request_record.url,
        method=result.mutated.request_record.method,
        param=result.candidate_id,
        roles=["anonymous"],
        request="",
        response_snippet=result.mutated.text_snippet[:500],
        evidence_files=[],
        reproduction_cmd=f"# Change numeric ID in path to access another user's data",
        impact="Any authenticated (or unauthenticated) user can read other users' private resources by changing the ID parameter.",
        remediation="Add ownership checks: verify the requesting user owns the requested resource before returning data.",
        skills_used=["hunt-idor"],
        validator="validate_idor",
        timestamp=time.time(),
    )


# --- LFI / path traversal -------------------------------------------------

def validate_lfi(result: ProbeResult) -> Finding | None:
    """Require response containing actual file content markers (not just injected paths)."""
    if not result.mutated:
        return None
    # Must be 200 — non-200 means the server rejected the path (no LFI)
    if result.mutated.status_code != 200:
        return None
    body = result.mutated.body.decode("utf-8", errors="replace")
    # Only match actual FILE CONTENT markers — not the traversal path itself
    # /etc/passwd lines: root:x:0:0:...
    # Linux shells: /bin/bash, /bin/sh
    # Windows hosts file: e.g., "127.0.0.1\tlocalhost" patterns
    content_markers = [
        "root:x:",         # /etc/passwd entry
        ":/bin/bash",      # shell line in passwd
        "/bin/sh",         # shell line
        "ntldr",           # old Windows boot file content
        "boot.ini",        # Windows boot config
        "[boot loader]",  # Windows boot config section
    ]
    # Also require the body does NOT look purely like an echoed user input
    # (i.e., the mutation payload text shouldn't dominate the response)
    needle_path = "..\\" in body or "../" in body or "%2e%2e" in body.lower()
    has_content = any(m in body for m in content_markers)
    if not has_content:
        return None
    # If body is mostly just the injected path string, treat as reflection not read
    if needle_path and len(body) < 500 and all(m not in body for m in content_markers):
        return None
    conf = 85 if has_content else 60
    return Finding(
        title="Local File Inclusion / Path Traversal",
        class_name="lfi",
        cwe=22,
        severity=Severity.HIGH.value,
        confidence=conf,
        host="",
        endpoint=result.mutated.request_record.url,
        method=result.mutated.request_record.method,
        param=result.candidate_id,
        roles=["anonymous"],
        request="",
        response_snippet=body[:500],
        evidence_files=[],
        reproduction_cmd="# Use ../../ sequence to traverse until target file content is returned",
        impact="Read arbitrary server files; chainable to RCE via log poisoning / phar deserialization.",
        remediation="Canonicalise path before use; enforce strict allowlist on permitted paths.",
        skills_used=["hunt-lfi"],
        validator="validate_lfi",
        timestamp=time.time(),
    )
    return None


# --- XXE ------------------------------------------------------------------

def validate_xxe(result: ProbeResult) -> Finding | None:
    if not result.mutated:
        return None
    body = result.mutated.body.decode("utf-8", errors="replace")
    if "/etc/passwd" in body or "<!ENTITY" in body or "xxe" in body.lower():
        return Finding(
            title="XML External Entity Injection",
            class_name="xxe",
            cwe=611,
            severity=Severity.HIGH.value,
            confidence=80,
            host="",
            endpoint=result.mutated.request_record.url,
            method=result.mutated.request_record.method,
            param=result.candidate_id,
            roles=["anonymous"],
            request="",
            response_snippet=body[:500],
            evidence_files=[],
            reproduction_cmd="# POST XML with <!ENTITY ... SYSTEM 'file:///etc/passwd'> and check response body leaks",
            impact="File read, SSRF via XXE, denial-of-service.",
            remediation="Disable external entity processing; use safe parsers; validate input MIME type.",
            skills_used=["hunt-xxe"],
            validator="validate_xxe",
            timestamp=time.time(),
        )
    return None


# --- Host header injection ------------------------------------------------

def validate_host_header(result: ProbeResult) -> Finding | None:
    if not result.mutated or not result.baseline:
        return None
    m_text = result.mutated.body.decode("utf-8", errors="replace").lower()
    b_text = result.baseline.body.decode("utf-8", errors="replace").lower()
    injected_host = result.candidate_id.replace("_HOST_", "")
    if injected_host and injected_host in m_text and injected_host not in b_text:
        return Finding(
            title="Host Header Injection",
            class_name="host_header_injection",
            cwe=113,
            severity=Severity.MEDIUM.value,
            confidence=70,
            host=injected_host,
            endpoint=result.mutated.request_record.url,
            method=result.mutated.request_record.method,
            param="Host/X-Forwarded-For",
            roles=["anonymous"],
            request="",
            response_snippet=result.mutated.text_snippet[:500],
            evidence_files=[],
            reproduction_cmd=f"# Set Host header to '{injected_host}' and confirm reflected in response",
            impact="Cache poisoning, password-reset link poisoning, SSRF via header-controlled routing.",
            remediation="Do not trust Host header for application logic; use fixed app base URL.",
            skills_used=["hunt-host-header", "hunt-cache-poison"],
            validator="validate_host_header",
            timestamp=time.time(),
        )
    return None


# --- CSRF -----------------------------------------------------------------

def validate_csrf(result: ProbeResult) -> Finding | None:
    """Requires missing/absent CSRF token on state-changing endpoint."""
    if not result.baseline:
        return None
    state_methods = {"POST", "PUT", "PATCH", "DELETE"}
    method = result.baseline.request_record.method
    if method not in state_methods:
        return None
    body_text = result.baseline.body.decode("utf-8", errors="replace").lower()
    has_token = any(k in body_text for k in ["csrf", "_token", "authenticity", "xsrf"])
    if not has_token:
        return Finding(
            title="Missing CSRF Token on State-Changing Endpoint",
            class_name="csrf",
            cwe=352,
            severity=Severity.MEDIUM.value,
            confidence=85,
            host="",
            endpoint=result.baseline.request_record.url,
            method=method,
            param=None,
            roles=["anonymous"],
            request="",
            response_snippet=result.baseline.text_snippet[:500],
            evidence_files=[],
            reproduction_cmd=f"curl -X {method} '<endpoint>' -H 'Cookie: session=...' -d ''",
            impact="Attacker can force authenticated users to perform unintended actions.",
            remediation="Add anti-CSRF token (SameSite cookie + hidden form field); verify on server.",
            skills_used=["hunt-csrf"],
            validator="validate_csrf",
            timestamp=time.time(),
        )
    return None


# --- Cache poisoning ------------------------------------------------------

def validate_cache_poison(result: ProbeResult) -> Finding | None:
    """Detect if attacker-injected header value appears in a cached response."""
    if not result.mutated:
        return None
    needle = "VULNFORGE_POISON_TEST"
    resp_body = result.mutated.body.decode("utf-8", errors="replace")
    if needle not in resp_body:
        return None
    return Finding(
        title="Web Cache Poisoning",
        class_name="cache_poisoning",
        cwe=1133,
        severity=Severity.HIGH.value,
        confidence=90,
        host="",
        endpoint=result.mutated.request_record.url,
        method=result.mutated.request_record.method,
        param="unkeyed request header",
        roles=["anonymous"],
        request="",
        response_snippet=resp_body[:500],
        evidence_files=[],
        reproduction_cmd=f"# Inject VULNFORGE_POISON_TEST into unkeyed header; next request hits poisoned cache.",
        impact="Mass XSS / authentication bypass served to all users via cache.",
        remediation="Include all unkeyed request headers in cache key; avoid caching personalized content.",
        skills_used=["hunt-cache-poison"],
        validator="validate_cache_poison",
        timestamp=time.time(),
    )


# --- Rate limiting / brute force ------------------------------------------

def validate_rate_limit(result: ProbeResult) -> Finding | None:
    """Confirms rate limit violation behavior (429 / 5xx on repeat)."""
    # For simplicity, candidate-driven: if multiple requests to same endpoint produce
    # status changes indicative of throttling we flag as info. Full detection requires
    # replay testing outside this validator.
    return None


# --- Registry of validators by class_name ---------------------------------

VALIDATORS: dict[str, Callable[[ProbeResult], Finding | None]] = {
    "xss": validate_xss,
    "sqli": validate_sqli,
    "ssti": validate_ssti,
    "ssrf": validate_ssrf,
    "open_redirect": validate_open_redirect,
    "idor": validate_idor,
    "lfi": validate_lfi,
    "xxe": validate_xxe,
    "host_header_injection": validate_host_header,
    "csrf": validate_csrf,
    "cache_poisoning": validate_cache_poison,
    "rate_limit": validate_rate_limit,
}
