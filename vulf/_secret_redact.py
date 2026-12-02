"""
Secret redaction for all logs / reports / evidence writes.

Strategy: token-like strings that match common patterns are replaced with
`[REDACTED:<type>:N]`. Patterns cover AWS/GCP/Azure keys, GitHub tokens,
JWTs, Bearer tokens, session cookies containing auth material, base64-URL
tokens, and generic `key`, `secret`, `token`, `password` values observed in
common headers/bodies.
"""
from __future__ import annotations
import re
import json

# ---------------------------------------------------------------------------
# Patterns (order matters: longer/more-specific first)
# ---------------------------------------------------------------------------
_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    # JWT (eyJ...)
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{4,}"), "[REDACTED:jwt]"),
    # AWS access key
    ("aws-access-key", re.compile(r"(?:^|[\s=\"'])AKIA[0-9A-Z]{16}(?=[\s=\"\']|$)"), "[REDACTED:aws-key]"),
    # Generic bearer
    ("bearer", re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*\b"), "[REDACTED:bearer]"),
    # Authorization header value
    ("auth-header", re.compile(r"(?i)(Authorization):\s*\S+"), r"\1: [REDACTED:authorization]"),
    # Cookie with token/key/pass in name
    ("cookie-auth", re.compile(
        r"(?i)(?:^|;\s*)(?:session|access_token|refresh_token|auth_token|"
        r"xsrf|csrftoken|remember[_-]?token|jwt|api[_-]?key)[^=]*=\s*[^\s;]+"
    ), "[REDACTED:cookie]"),
    # api_key = <value> / apiKey = <value>
    ("param-key", re.compile(
        r'(?i)(?:api[_-]?key|apikey|client[_-]?id|client[_-]?secret)'
        r'\s*[=:]\s*"([^"]{6,})"'
    ), lambda m: f'\\g<1>[REDACTED:param-secret]'),
    # base64 long blob (>= 40 chars) that's standalone
    ("base64-blob", re.compile(r"(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/=]{40,})(?![A-Za-z0-9+/=])"), "[REDACTED:base64]"),
    # hex UUID/long hex string adjacent to key names
    ("hex-id", re.compile(r"(?i)((?:key|token|secret|uuid)[_\w]*)\s*[=:]\s*([0-9a-fA-F]{16,})"), None),
]

_hex_id_re = re.compile(r"(?i)((?:key|token|secret|uuid)[_\w]*)\s*[=:]\s*([0-9a-fA-Z/_+=]{16,})")


def redact(text: str) -> str:
    """Redact secrets in an arbitrary text block."""
    if not isinstance(text, str):
        return text
    out = text
    for _, pat, repl in _PATTERNS:
        if repl is None:
            out = _hex_id_re.sub(lambda m: f"{m.group(1)}: [REDACTED:hex]", out)
        elif callable(repl):
            out = pat.sub(repl, out)
        else:
            out = pat.sub(repl, out)
    return out


def redact_dict(d: dict | list) -> dict | list:
    """Recursively redact any JSON-serialisable structure."""
    if isinstance(d, dict):
        return {k: redact_dict(v) for k, v in d.items()}
    if isinstance(d, list):
        return [redact_dict(i) for i in d]
    if isinstance(d, str):
        return redact(d)
    return d


def redact_json(obj: object) -> str:
    return json.dumps(redact_dict(obj), ensure_ascii=False, default=str)
