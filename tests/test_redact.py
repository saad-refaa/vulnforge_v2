"""Tests for secret redaction across tokens, JWTs, cookies, keys."""
from __future__ import annotations
import pytest

from vulf._secret_redact import redact, redact_dict


def test_jwt_redacted():
    txt = 'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'
    out = redact(txt)
    assert "eyJhbG" not in out
    assert "[REDACTED:jwt]" in out or "[REDACTED:bearer]" in out


def test_aws_key_redacted():
    txt = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"
    out = redact(txt)
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "[REDACTED:aws-key]" in out


def test_bearer_token_redacted():
    txt = "Authorization: Bearer abc123xyz789secret"
    out = redact(txt)
    assert "abc123xyz789secret" not in out


def test_cookie_auth_redacted():
    txt = "session=s%3Aabcdef123456; access_token=tok_xyz"
    out = redact(txt)
    assert "abcdef123456" not in out


def test_non_secret_passthrough():
    txt = "Hello world this is a normal response body"
    out = redact(txt)
    assert out == txt


def test_dict_recursion():
    d = {"token": "AKIAIOSFODNN7EXAMPLE", "message": "hello"}
    out = redact_dict(d)
    assert out["token"] != "AKIAIOSFODNN7EXAMPLE"
