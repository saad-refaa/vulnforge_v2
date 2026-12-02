"""
VULNFORGE HTTP client — single chokepoint with:
- per-role auth
- rate limiting + backoff
- request budget (max_requests)
- evidence capture (req/resp on disk)
- secret redaction in logged output
- optional multi-role differential testing support
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
from dataclasses import dataclass, field
from datetime import datetime
from functools import wraps
from pathlib import Path
from typing import Any, AsyncIterator, Callable
from urllib.parse import urlparse

import httpx

from ._secret_redact import redact, redact_dict
from .models import AuthRole


# ---------- helpers --------------------------------------------------------

def _safe_url(url: str) -> str:
    try:
        parsed = urlparse(url)
        return f"{parsed.scheme}://{parsed.hostname}{parsed.path or '/'}"
    except Exception:
        return url[:200]


@dataclass
class RequestRecord:
    timestamp: float
    role: str | None
    method: str
    url: str
    headers: dict[str, str]
    body: bytes | None
    follow_redirects: bool
    timeout: float

    def fingerprint(self) -> str:
        payload = f"{self.method}|{_safe_url(self.url)}|{hashlib.sha256(self.body or b'').hexdigest()}|{'|'.join(sorted(self.headers.keys()))}"
        return hashlib.sha256(payload.encode()).hexdigest()[:24]


@dataclass
class ResponseSnapshot:
    status_code: int
    headers: dict[str, str]
    body: bytes
    elapsed_ms: float
    url_final: str
    redirected_from: list[str]
    request_record: RequestRecord

    @property
    def body_hash(self) -> str:
        return hashlib.sha256(self.body).hexdigest()[:16]

    @property
    def text_snippet(self) -> str:
        return self.body.decode("utf-8", errors="replace")[:800]

    def to_evidence_file(self, evidence_dir: Path, label: str) -> Path:
        fname = f"{self.request_record.fingerprint()}_{label}.jsonl"
        path = evidence_dir / fname
        rec = {
            "label": label,
            "timestamp": self.request_record.timestamp,
            "request": {
                "method": self.request_record.method,
                "url": self.request_record.url,
                "headers": redact_dict(self.request_record.headers),
                "body_length": len(self.request_record.body or b""),
            },
            "response": {
                "status": self.status_code,
                "headers": redact_dict(dict(self.headers)),
                "body_length": len(self.body),
                "body_hash": self.body_hash,
                "elapsed_ms": round(self.elapsed_ms, 2),
            },
            "redacted_body_preview": redact(self.text_snippet),
        }
        path.write_text(json.dumps(rec, indent=2), encoding="utf-8")
        return path


# ---------- rate limiter ---------------------------------------------------

class RateLimiter:
    def __init__(self, max_per_second: float, burst: int):
        self._rate = max_per_second
        self._burst = burst
        self._semaphore = asyncio.Semaphore(burst)
        self._lock = asyncio.Lock()
        self._timestamps: list[float] = []
        self._total = 0
        self._rejected_out_of_budget = 0
        self._backoff_count = 0

    async def acquire(self, budget: int | None, used: int, req_id: str) -> None:
        if budget is not None and used >= budget:
            self._rejected_out_of_budget += 1
            raise BudgetExceeded(f"request budget exhausted (used={used}, limit={budget})")
        await self._semaphore.acquire()
        async with self._lock:
            now = time.monotonic()
            cutoff = now - 1.0
            self._timestamps = [t for t in self._timestamps if t > cutoff]
            if len(self._timestamps) >= self._rate:
                wait = self._timestamps[0] - cutoff + 0.001
                self._semaphore.release()
                await asyncio.sleep(wait)
            self._timestamps.append(time.monotonic())
            self._total += 1

    @property
    def total(self) -> int:
        return self._total

    @property
    def rejected_out_of_budget(self) -> int:
        return self._rejected_out_of_budget


class BudgetExceeded(Exception):
    pass


# ---------- transport wrapper ----------------------------------------------

@dataclass
class TransportContext:
    client: httpx.AsyncClient
    session_dir: Path
    evidence_dir: Path
    rate_limiter: RateLimiter
    budget: int | None
    requests_used: int = 0
    on_request_sent: Callable[[RequestRecord], None] | None = None

    async def request(
        self,
        method: str,
        url: str,
        *,
        role: AuthRole | None = None,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        body: bytes | str | None = None,
        timeout: float = 10.0,
        evidence_label: str = "baseline",
    ) -> ResponseSnapshot:
        await self.rate_limiter.acquire(self.budget, self.requests_used, url)
        self.requests_used += 1

        # Build final request
        final_headers = dict(self.client.headers)
        if role:
            if role.cookie:
                c = final_headers.get("cookie", "")
                final_headers["cookie"] = f"{c}; {role.cookie}".strip().lstrip("; ")
            if role.header_auth:
                final_headers.setdefault("Authorization", role.header_auth)
            if role.token:
                final_headers.setdefault("Authorization", f"Bearer {role.token}")
        if headers:
            final_headers.update(headers)

        body_bytes: bytes | None = None
        if isinstance(body, str):
            body_bytes = body.encode("utf-8")
        elif isinstance(body, bytes):
            body_bytes = body

        record = RequestRecord(
            timestamp=time.time(),
            role=role.name if role else None,
            method=method,
            url=url,
            headers=final_headers,
            body=body_bytes,
            follow_redirects=self.client.follow_redirects,
            timeout=timeout,
        )

        start = time.monotonic()
        redirect_urls: list[str] = []
        resp = await self.client.request(
            method,
            url,
            params=params,
            headers=final_headers,
            content=body_bytes,
            timeout=timeout,
        )
        elapsed = (time.monotonic() - start) * 1000.0
        if len(resp.history) > 0:
            redirect_urls = [r.url for r in resp.history]

        snapshot = ResponseSnapshot(
            status_code=resp.status_code,
            headers=dict(resp.headers),
            body=resp.content,
            elapsed_ms=elapsed,
            url_final=str(resp.url),
            redirected_from=redirect_urls,
            request_record=record,
        )
        snapshot.to_evidence_file(self.evidence_dir, evidence_label)
        if self.on_request_sent:
            self.on_request_sent(record)
        return snapshot

    async def stream(
        self,
        method: str,
        url: str,
        *,
        role: AuthRole | None = None,
        **kw: Any,
    ) -> AsyncIterator[ResponseSnapshot]:
        chunked_body = bytearray()
        snap = await self.request(method, url, role=role, **kw)
        yield snap


# ---------- factory --------------------------------------------------------

def build_transport(
    target_base: str,
    session_dir: Path,
    rate_limit: tuple[float, int] = (5.0, 20),
    max_requests: int | None = None,
    default_headers: dict[str, str] | None = None,
    verify_ssl: bool = True,
) -> TransportContext:
    session_dir.mkdir(parents=True, exist_ok=True)
    evidence_dir = session_dir / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)

    client_kwargs: dict[str, Any] = {
        "base_url": target_base,
        "follow_redirects": False,
        "verify": verify_ssl,
        "limits": httpx.Limits(max_connections=20, max_keepalive_connections=5),
    }
    if default_headers:
        client_kwargs["headers"] = default_headers.copy()

    rl = RateLimiter(rate_limit[0], rate_limit[1])
    ctx = TransportContext(
        client=httpx.AsyncClient(**client_kwargs),
        session_dir=session_dir,
        evidence_dir=evidence_dir,
        rate_limiter=rl,
        budget=max_requests,
    )
    return ctx
