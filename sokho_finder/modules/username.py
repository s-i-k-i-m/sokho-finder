"""Username reconnaissance.

Two engines cooperate here:

* the **native** scanner reads ``data/sites.json`` and probes every site
  concurrently (no external dependency), and
* **Sherlock** / **Maigret** are invoked through ``modules.external`` when
  the user asks for them and they are installed.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence

from ..core.engine import Engine
from ..core.http import Response, fetch, quote
from ..models import (
    BLOCKED,
    CONFIDENCE_LOW,
    ERROR,
    FOUND,
    INFO,
    NOT_FOUND,
    UNKNOWN,
    Finding,
)

SITES_FILE = Path(__file__).resolve().parent.parent / "data" / "sites.json"

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")

_SITE_CACHE: Optional[List[Dict]] = None


def load_sites() -> List[Dict]:
    global _SITE_CACHE
    if _SITE_CACHE is None:
        with SITES_FILE.open(encoding="utf-8") as handle:
            _SITE_CACHE = json.load(handle).get("sites", [])
    return list(_SITE_CACHE)


def categories() -> List[str]:
    seen: List[str] = []
    for site in load_sites():
        category = site.get("category", "other")
        if category not in seen:
            seen.append(category)
    return sorted(seen)


def build_url(template: str, username: str) -> str:
    """Fill a site template with a URL-encoded username."""

    return (
        template.replace("{username}", quote(username))
        .replace("{username_lower}", username.lower())
        .replace("{username_raw}", username)
    )


def _classify(site: Dict, response: Response) -> tuple[str, str]:
    found_status = set(site.get("found_status", [200, 201, 202]))
    not_found_status = set(site.get("not_found_status", [404, 410]))

    if response.status == 0:
        return ERROR, response.error or "connection failed"
    if response.status in not_found_status:
        return NOT_FOUND, f"HTTP {response.status}"
    if response.status in found_status:
        body = (response.text or "").lower()
        for marker in site.get("error_text", []):
            if marker.lower() in body:
                return NOT_FOUND, f"soft-404 marker: {marker}"
        return FOUND, f"HTTP {response.status}"
    if response.status in (401, 403, 429, 451, 999):
        return BLOCKED, f"HTTP {response.status} (anti-bot / auth wall)"
    return UNKNOWN, f"HTTP {response.status}"


def check_site(site: Dict, username: str, engine: Engine) -> Finding:
    url = build_url(site["url"], username)
    profile = build_url(site.get("profile", site["url"]), username)

    response = fetch(
        url,
        timeout=engine.timeout,
        insecure=engine.insecure,
        headers=site.get("headers"),
    )
    status, detail = _classify(site, response)

    extra: Dict[str, object] = {"http_status": response.status}
    if site.get("note"):
        extra["note"] = site["note"]
    if site.get("category"):
        extra["category"] = site["category"]

    return Finding(
        module="username",
        target=username,
        platform=site["name"],
        status=status,
        url=profile if status == FOUND else "",
        detail=detail,
        confidence="high" if site.get("reliable", True) else CONFIDENCE_LOW,
        extra=extra,
    )


def _select(
    sites: Iterable[Dict],
    only: Optional[Sequence[str]],
    exclude: Optional[Sequence[str]],
    category_filter: Optional[Sequence[str]],
    include_unreliable: bool,
) -> List[Dict]:
    only_set = {name.strip().lower() for name in only or [] if name.strip()}
    exclude_set = {name.strip().lower() for name in exclude or [] if name.strip()}
    category_set = {name.strip().lower() for name in category_filter or [] if name.strip()}

    selected: List[Dict] = []
    for site in sites:
        name = site["name"].lower()
        if only_set and name not in only_set:
            continue
        if exclude_set and name in exclude_set:
            continue
        if category_set and site.get("category", "other").lower() not in category_set:
            continue
        if not include_unreliable and not site.get("reliable", True):
            continue
        selected.append(site)
    return selected


def scan_username(
    username: str,
    engine: Engine,
    categories: Optional[Sequence[str]] = None,
    only: Optional[Sequence[str]] = None,
    exclude: Optional[Sequence[str]] = None,
    include_unreliable: bool = False,
) -> List[Finding]:
    """Probe every selected site and return the findings."""

    username = username.strip().lstrip("@")
    if not USERNAME_RE.match(username):
        finding = Finding(
            module="username",
            target=username,
            platform="validation",
            status=ERROR,
            detail="username must match [A-Za-z0-9_.-]{1,64}",
        )
        engine.add(finding)
        return [finding]

    sites = _select(load_sites(), only, exclude, categories, include_unreliable)
    if not sites:
        engine.log("[yellow]No sites selected - check --only/--category filters.[/yellow]")
        return []

    engine.log(
        f"[dim]native engine | probing {len(sites)} sites "
        f"with {engine.workers} workers...[/dim]"
    )

    findings = engine.map(lambda site: check_site(site, username, engine), sites)
    for finding in findings:
        engine.add(finding)

    found = sum(1 for finding in findings if finding.status == FOUND)
    engine.log(f"[dim]native engine done | {found} profile(s) found[/dim]")
    return findings


# --------------------------------------------------------------------------
# Backwards-compatible helpers used by the legacy ``username sherlock`` and
# ``username maigret`` commands (and by any external import).
# --------------------------------------------------------------------------
def _run_external_and_dump(
    tool: str, username: str, output_dir: Path
) -> dict:
    from . import external

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    engine = Engine(quiet=True)
    success = external.run_external(tool, "username", username, engine)
    result = engine.finish("username", username)

    found = [finding for finding in result.findings if finding.status == FOUND]
    output_file = output_dir / f"{tool}_{username}.txt"
    lines = [f"# {tool} results for {username}", ""]
    lines += [f"{finding.platform}: {finding.url}" for finding in found]
    output_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return {
        "tool": tool,
        "success": success,
        "output_file": str(output_file),
        "found": len(found),
        "stdout": "\n".join(f"{f.platform}: {f.url}" for f in found)[-5000:],
        "stderr": "",
    }


def run_sherlock(username: str, output_dir: Path) -> dict:
    return _run_external_and_dump("sherlock", username, output_dir)


def run_maigret(username: str, output_dir: Path) -> dict:
    return _run_external_and_dump("maigret", username, output_dir)
