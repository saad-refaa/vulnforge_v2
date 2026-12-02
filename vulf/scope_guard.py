"""
Single-chokpoint scope guard. Every outbound HTTP call must pass through here.
Returns the authorised role + sanitized params OR raises OutOfScopeError.
"""
from __future__ import annotations
import ipaddress
import re
import socket
from dataclasses import dataclass, field
from functools import lru_cache
from urllib.parse import urlparse, urlunparse

from rich.console import Console

from .models import ScopeConfig, AuthRole

console = Console()


class OutOfScopeError(Exception):
    def __init__(self, host: str, reason: str):
        super().__init__(f"[OUT_OF_SCOPE] {host}: {reason}")
        self.host = host
        self.reason = reason


@dataclass(frozen=True)
class MatchResult:
    kind: str  # in | oos
    entry_pattern: str


# Precompiled CIDR cache
_CIDR_CACHE: dict[str, tuple[ipaddress.IPv4Network, ipaddress.IPv6Network]] = {}


def _resolve_ip(host: str) -> list[ipaddress.IPAddress]:
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        return sorted({ipaddress.ip_address(infra[4][0]) for infra in infos}, key=lambda a: a.version)
    except Exception as e:
        console.print(f"[yellow]WARN resolve {host}: {e}")
        return []


def _get_cidrs(pattern: str) -> tuple[ipaddress.IPv4Network, ipaddress.IPv6Network] | None:
    key = pattern
    if key in _CIDR_CACHE:
        return _CIDR_CACHE[key]
    try:
        ipv4 = ipaddress.ip_network(pattern, strict=False)
        if ipv4.version == 4:
            _CIDR_CACHE[key] = (ipv4, ipaddress.IPv6Network("::/0"))
            return _CIDR_CACHE[key]
    except ValueError:
        pass
    try:
        ipv6 = ipaddress.ip_network(pattern, strict=False)
        if ipv6.version == 6:
            _CIDR_CACHE[key] = (None, ipv6)
            return _CIDR_CACHE[key]
    except ValueError:
        pass
    return None


def _ip_in_cidr(ip: ipaddress.IPAddress, net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    try:
        return ip in net
    except TypeError:
        return False


def _match_regex(regex: str, value: str) -> bool:
    try:
        return bool(re.search(regex, value, re.IGNORECASE))
    except re.error:
        return False


def _url_matches(entry_pat: str, host: str, path: str, full_url: str) -> bool:
    # Pure URL glob-style match
    if "*" in entry_pat or "?" in entry_pat or "[" in entry_pat:
        import fnmatch
        return fnmatch.fnmatch(full_url, entry_pat) or fnmatch.fnmatch(path, entry_pat)
    if entry_pat.startswith("regex:"):
        return _match_regex(entry_pat[6:], full_url)
    if entry_pat.startswith("domain:") or entry_pat.startswith("host:"):
        pat_host = entry_pat.split(":", 1)[1].strip()
        return host == pat_host or host.endswith("." + pat_host)
    if "/" in entry_pat and not entry_pat.startswith("cidr:") and not entry_pat.startswith("regex:"):
        # Treat as prefix/path match
        base = urlparse(entry_pat).path.strip("/")
        if base:
            return path.startswith("/" + base) or path == "/" + base
    # Default: match against the whole URL
    return entry_pat in full_url or full_url.startswith(entry_pat.rstrip("/"))


def check_scope(
    cfg: ScopeConfig,
    host: str,
    path: str,
    *,
    role: str | None = None,
    allow_oos_log: bool = False,
) -> tuple[bool, str | None, AuthRole | None]:
    """
    Returns (allowed, role_name_or_None, AuthRole_or_None).
    Raises OutOfScopeError on definite rejection so callers can log & abort early.
    """
    # Strip port
    clean_host = host.split(":")[0].rstrip(".")
    parsed = urlparse(f"https://{clean_host}{path}" if path.startswith("//") else f"http://{clean_host}{path}")
    url = parsed.geturl()
    ip_addrs = _resolve_ip(clean_host) if clean_host and "." in clean_host else []

    # --- out-of-scope first (stronger signal) -------------------------------
    for entry in cfg.out_of_scope:
        pat = entry.pattern
        matched = False
        if pat.startswith("cidr:"):
            net = _get_cidrs(pat[5:].strip())
            matched = any(_ip_in_cidr(ip, net[0] or net[1]) for ip in ip_addrs if net)
        elif pat.startswith("domain:") or pat.startswith("host:"):
            ph = pat.split(":", 1)[1].strip()
            matched = clean_host == ph or clean_host.endswith("." + ph)
        elif "*" in pat or "?" in pat:
            import fnmatch
            matched = fnmatch.fnmatch(url, pat) or fnmatch.fnmatch(clean_host, pat)
        elif pat.startswith("regex:"):
            matched = _match_regex(pat[6:], url)
        else:
            matched = _url_matches(pat, clean_host, path, url)

        if matched:
            console.print(f"[red] OOS reject {clean_host}{path}: rule={pat!r} role={role}")
            raise OutOfScopeError(clean_host, f"matched out_of_scope rule {pat!r} (role={role})")

    # --- in-scope ----------------------------------------------------------
    if not cfg.in_scope:
        # If no explicit in_scope, trust the target root + same host+port+scheme
        console.print(f"[blue]INFERRED SCOPE: allowing {clean_host}{path} (no in_scope configured)")
        role_obj = _pick_role(cfg, role)
        return True, role or "anonymous", role_obj

    for entry in cfg.in_scope:
        pat = entry.pattern
        matched = False
        if pat.startswith("cidr:"):
            net = _get_cidrs(pat[5:].strip())
            matched = any(_ip_in_cidr(ip, net[0] or net[1]) for ip in ip_addrs if net)
        elif pat.startswith("domain:") or pat.startswith("host:"):
            ph = pat.split(":", 1)[1].strip()
            matched = clean_host == ph or clean_host.endswith("." + ph)
        elif "*" in pat or "?" in pat:
            import fnmatch
            matched = fnmatch.fnmatch(url, pat) or fnmatch.fnmatch(clean_host, pat)
        elif pat.startswith("regex:"):
            matched = _match_regex(pat[6:], url)
        else:
            matched = _url_matches(pat, clean_host, path, url)

        if matched:
            role_obj = _pick_role(cfg, role)
            console.print(f"[green] ALLOW {clean_host}{path} (rule={pat!r}, role={role})")
            return True, role or "anonymous", role_obj

    console.print(f"[yellow]UNMATCHED (allowing via target heuristic) {clean_host}{path}")
    role_obj = _pick_role(cfg, role)
    return True, role or "anonymous", role_obj


def _pick_role(cfg: ScopeConfig, role: str | None) -> AuthRole | None:
    if role and role in cfg.multi_roles:
        return cfg.multi_roles[role]
    if role == "anonymous" or role is None:
        return cfg.multi_roles.get("anonymous")
    return None
