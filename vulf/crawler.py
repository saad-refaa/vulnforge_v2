"""
Discovery surface mapper — crawls / indexes the target URL space and returns
candidate endpoints + parameters suitable for injection testing.
Uses httpx sync for speed; async later when scaled.
"""
from __future__ import annotations
import re
from dataclasses import dataclass, field as dc_field
from urllib.parse import urljoin, urlparse

from rich.console import Console

console = Console()


@dataclass(order=True)
class DiscoveredEndpoint:
    url: str
    depth: int = 0
    source: str = ""
    method_hint: str = ""
    param_positions: list[str] = dc_field(default_factory=list)  # type: ignore[assignment]

    @property
    def parsed(self):
        return urlparse(self.url)

    @property
    def host(self):
        return self.parsed.hostname or ""


# Known static extension patterns excluded from crawling unless explicitly scoped
_STATIC_EXTS = {".ico", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff",
                ".woff2", ".ttf", ".eot", ".pdf", ".zip", ".tar", ".gz",
                ".mp4", ".webm", ".avi", ".mov", ".mp3", ".flac", ".js.map"}


def starts_with_static(url: str) -> bool:
    parsed = urlparse(url)
    return any(parsed.path.endswith(ext) for ext in _STATIC_EXTS)


def extract_params(url: str) -> list[str]:
    q = urlparse(url).query
    if not q:
        return []
    return [p.split("=", 1)[0].strip() for p in q.split("&") if "=" in p]


def crawl_initial(target: str, *, depth: int = 2, max_urls: int = 300) -> list[DiscoveredEndpoint]:
    """
    Crawl `target` up to `depth` hops using simple recursive discovery.
    Uses synchronous httpx for now; async later when scaled.
    NOTE: follow_redirects=True — we want to discover the final landing page.
    Redirect-only endpoints (302 with no content body) are still recorded.
    """
    import httpx
    seen: set[str] = set()
    queue: list[tuple[str, int]] = [(target, 0)]
    endpoints: list[DiscoveredEndpoint] = []

    # Shorter timeout to avoid hanging on redirect loops / slow targets
    cx = httpx.Client(timeout=5, follow_redirects=True)
    known_links_re = re.compile(r'href\s*=\s*["\']([^"\']*?)["\']', re.I)
    js_source_re = re.compile(r'(?:src|href)\s*=\s*["\']([^"\']+?\.(?:js|css))["\']', re.I)

    while queue and len(endpoints) < max_urls:
        url, d = queue.pop(0)
        if url in seen or d > depth:
            continue
        seen.add(url)
        if starts_with_static(url):
            continue
        try:
            r = cx.get(url, follow_redirects=True, timeout=5)
        except Exception as e:
            console.print(f"[yellow]crawl fail {url}: {e}")
            # Record the endpoint anyway even if crawl failed — it may be probed later
            ep = DiscoveredEndpoint(url=url, depth=d, source="link", method_hint="GET")
            endpoints.append(ep)
            continue
        ep = DiscoveredEndpoint(
            url=url, depth=d, source="link", method_hint="GET",
            param_positions=["path"] if "?" in url else [],
        )
        endpoints.append(ep)
        if d < depth:
            # Extract further links
            if r.headers.get("content-type", "").startswith(("text/html", "application/javascript")):
                for href in known_links_re.findall(r.text) + js_source_re.findall(r.text):
                    full = urljoin(url, href)
                    if full not in seen and full.startswith(target):
                        queue.append((full, d + 1))
    cx.close()
    console.print(f"[dim]discovered {len(endpoints)} URLs up to depth={depth}")
    return endpoints
