"""Shared helpers for HTTP requests, DNS-over-HTTPS queries, and entity extraction."""

from __future__ import annotations

import re
from typing import Any, Optional

import requests

DEFAULT_HEADERS = {
    "User-Agent": "SokhoFinder/2.0 (OSINT Recon Framework; +https://github.com/s-i-k-i-m/sokho-finder)",
    "Accept": "application/json, text/html;q=0.9, */*;q=0.8",
}

EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
URL_RE = re.compile(r"https?://[^\s\"'<>()]+")

SOCIAL_PATTERNS: dict[str, re.Pattern[str]] = {
    "github": re.compile(r"https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)"),
    "gitlab": re.compile(r"https?://(?:www\.)?gitlab\.com/([A-Za-z0-9_.-]+)"),
    "twitter": re.compile(r"https?://(?:www\.)?(?:twitter\.com|x\.com)/([A-Za-z0-9_]+)"),
    "instagram": re.compile(r"https?://(?:www\.)?instagram\.com/([A-Za-z0-9_.]+)"),
    "linkedin": re.compile(r"https?://(?:www\.)?linkedin\.com/(?:in|company)/([A-Za-z0-9_.-]+)"),
    "telegram": re.compile(r"https?://(?:t\.me|telegram\.me)/([A-Za-z0-9_]+)"),
    "youtube": re.compile(r"https?://(?:www\.)?youtube\.com/(?:@|c/|channel/)([A-Za-z0-9_.-]+)"),
}


def build_session(proxy: Optional[str] = None) -> requests.Session:
    """Create a configured requests session with optional proxy support."""
    session = requests.Session()
    session.headers.update(DEFAULT_HEADERS)
    if proxy:
        session.proxies.update({"http": proxy, "https": proxy})
    return session


def fetch_json(
    url: str,
    *,
    timeout: int = 10,
    params: Optional[dict[str, Any]] = None,
    headers: Optional[dict[str, str]] = None,
    proxy: Optional[str] = None,
) -> tuple[Optional[Any], Optional[str]]:
    """Safely fetch and decode JSON from an HTTP endpoint."""
    try:
        with build_session(proxy=proxy) as session:
            resp = session.get(url, params=params, headers=headers, timeout=timeout)
            if resp.status_code == 200:
                return resp.json(), None
            return None, f"HTTP {resp.status_code}"
    except requests.RequestException as exc:
        return None, str(exc)
    except ValueError:
        return None, "Invalid JSON response"


def doh_query(domain: str, record_type: str = "A", timeout: int = 8) -> list[str]:
    """Resolve DNS records via DNS-over-HTTPS (Google DoH with Cloudflare fallback)."""
    endpoints = [
        ("https://dns.google/resolve", {"name": domain, "type": record_type}),
        ("https://cloudflare-dns.com/dns-query", {"name": domain, "type": record_type}),
    ]
    for url, params in endpoints:
        data, _ = fetch_json(
            url,
            timeout=timeout,
            params=params,
            headers={"Accept": "application/dns-json"},
        )
        if isinstance(data, dict) and "Answer" in data:
            values: list[str] = []
            for ans in data.get("Answer", []):
                val = str(ans.get("data", "")).strip().strip('"')
                if val and val not in values:
                    values.append(val)
            return values
    return []


def extract_emails(text: str) -> list[str]:
    """Extract unique email addresses from text while filtering asset filenames."""
    ignored_exts = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".js")
    found = {
        m.lower()
        for m in EMAIL_RE.findall(text)
        if not m.lower().endswith(ignored_exts)
    }
    return sorted(found)


def extract_social_links(text: str) -> dict[str, list[str]]:
    """Extract social platform handles from HTML or profile text."""
    results: dict[str, list[str]] = {}
    for platform, pattern in SOCIAL_PATTERNS.items():
        handles = sorted({match for match in pattern.findall(text) if match})
        if handles:
            results[platform] = handles
    return results
