"""Tests for VULNFORGE core validators and scope guard."""
from __future__ import annotations
from pathlib import Path

import pytest

from vulf.models import EvidenceRef
from vulf.validators import ProbeResult, validate_xss, validate_sqli, validate_open_redirect, validate_csrf, validate_lfi


class MockRecord:
    def __init__(self, url: str, method: str = "GET"):
        self.url = url
        self.method = method


class MockSnapshot:
    def __init__(self, status: int, body: bytes, request_url: str, headers: dict | None = None, elapsed_ms: float = 0.1):
        self.status_code = status
        self.body = body
        self.request_record = MockRecord(request_url, "GET")
        self.headers = headers or {}
        self.elapsed_ms = elapsed_ms
        self.url_final = request_url

    @property
    def text_snippet(self):
        return self.body.decode("utf-8", errors="replace")[:800]


def _mk(baseline_body: bytes, mutated_body: bytes | None = None, klass: str = "xss", candidate_id: str = "q") -> ProbeResult:
    # Default Content-Type based on whether body looks like HTML
    mut_body = mutated_body or baseline_body
    ct = "text/html" if b"<html" in mut_body.lower() or b"<h1" in mut_body.lower() else "application/json"
    baseline = MockSnapshot(200, baseline_body, "http://example.com/search?q=world", headers={"content-type": "text/html"})
    mutated = MockSnapshot(200, mut_body, "http://example.com/search?q=$VF_XSS$", headers={"content-type": ct}) if mutated_body else baseline
    return ProbeResult(candidate_id=candidate_id, baseline=baseline, mutated=mutated)


def test_xss_validator_detects_reflected():
    base = b"<html><body><h1>Results for: world</h1></body></html>"
    mut = b'<html><body><h1>Results for: <script>$VF_XSS$</script></h1></body></html>'
    r = _mk(base, mut, klass="xss")
    finding = validate_xss(r)
    assert finding is not None
    assert finding.class_name == "xss"
    assert finding.confidence >= 70


def test_xss_validator_rejects_if_marker_already_present_in_baseline():
    base = b'<h1>Results for: <script>$VF_XSS$</script></h1>'
    mut = base
    r = _mk(base, mut, klass="xss")
    finding = validate_xss(r)
    assert finding is None  # already existed; not caused by mutation


def test_sqli_error_based_detection():
    base = b"OK"
    mut = b'Error in your SQL syntax near \'\''
    r = _mk(base, mut, klass="sqli")
    finding = validate_sqli(r)
    assert finding is not None
    assert finding.cwe == 89


def test_open_redirect_detected_when_location_changes():
    from vulf.validators import ProbeResult
    baseline = MockSnapshot(200, b"<html>", "http://example.com/redirect", headers={"location": "/index.html"})
    baseline.url_final = "/index.html"
    mutated = MockSnapshot(302, b"<html>", "http://example.com/redirect", headers={"location": "//evil.com/login"})
    mutated.url_final = "//evil.com/login"
    r = ProbeResult(candidate_id="url", baseline=baseline, mutated=mutated)
    finding = validate_open_redirect(r)
    assert finding is not None
    assert finding.class_name == "open_redirect"


def test_csrf_requires_state_change_method():
    # GET should not flag CSRF
    get_req = MockSnapshot(200, b"<form></form>", "http://x.com/f")
    get_req.request_record.method = "GET"
    r_get = ProbeResult(candidate_id="", baseline=get_req, mutated=None)
    assert validate_csrf(r_get) is None

    # POST with no token should flag
    post_req = MockSnapshot(200, b"<form><input name='data'></form>", "http://x.com/submit")
    post_req.request_record.method = "POST"
    r_post = ProbeResult(candidate_id="", baseline=post_req, mutated=None)
    finding = validate_csrf(r_post)
    assert finding is not None
def test_lfi_reads_passwd():
    base = _mk(b"/bin/bash", b"/bin/bash:x:0:0::/root:/bin/bash", klass="lfi")
    finding = validate_lfi(base)
    assert finding is not None
    assert finding.class_name == "lfi"
