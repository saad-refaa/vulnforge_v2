"""Test scope violation rejection — every OOS request must be logged & rejected before transport is touched."""
import pytest
from vulf.scope_guard import check_scope, OutOfScopeError
from vulf.models import ScopeConfig


@pytest.fixture
def strict_cfg():
    return ScopeConfig(
        target="https://in-scope.example.com",
        in_scope=[{"kind": "domain", "pattern": "in-scope.example.com"}],
        out_of_scope=[{"kind": "domain", "pattern": "evil.example.com"}],
        max_requests=100,
    )


def test_in_scope_host_allowed(strict_cfg):
    ok, role, auth = check_scope(strict_cfg, "in-scope.example.com", "/login")
    assert ok is True
    assert role == "anonymous"


def test_out_of_scope_host_rejected(strict_cfg):
    with pytest.raises(OutOfScopeError) as exc_info:
        check_scope(strict_cfg, "evil.example.com", "/admin")
    assert "evil.example.com" in str(exc_info.value)


def test_subdomain_of_scope_allowed(strict_cfg):
    ok, role, auth = check_scope(strict_cfg, "api.in-scope.example.com", "/v1/users")
    assert ok is True  # falls through to target heuristic when no explicit subdomain rule
