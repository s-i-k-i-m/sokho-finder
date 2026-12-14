"""Target detection and the shared scan dispatcher.

Both the CLI and the web dashboard call :func:`run_scan`, so a target is
always handled the same way regardless of the interface.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable, List, Optional

from .engine import Engine

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")
IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
IPV6_RE = re.compile(r"^[0-9A-Fa-f:]{2,39}$")
DOMAIN_RE = re.compile(r"^(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}$")
PHONE_RE = re.compile(r"^\+?[\d\s().-]{7,20}$")

KINDS = ("username", "email", "domain", "ip", "phone", "file")


def detect_kind(target: str) -> str:
    """Guess what kind of target the user gave us."""

    value = target.strip().strip('"').strip("'")

    if not value:
        return "username"
    if any(separator in value for separator in ("/", "\\")) and Path(value).is_file():
        return "file"
    if EMAIL_RE.match(value):
        return "email"
    if value.startswith(("http://", "https://")):
        host = value.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
        return "ip" if IPV4_RE.match(host) else "domain"
    if IPV4_RE.match(value):
        return "ip"
    if value.count(":") >= 2 and IPV6_RE.match(value):
        return "ip"
    if value.startswith("+") and PHONE_RE.match(value):
        return "phone"
    if (
        PHONE_RE.match(value)
        and not DOMAIN_RE.match(value)
        and sum(character.isdigit() for character in value) >= 7
    ):
        return "phone"
    if DOMAIN_RE.match(value):
        return "domain"
    if value.count(":") == 1 and DOMAIN_RE.match(value.split(":", 1)[0]):
        return "domain"
    return "username"


def run_scan(
    target: str,
    kind: str,
    engine: Engine,
    external: Optional[Iterable[str]] = None,
    subdomains: bool = True,
    categories: Optional[List[str]] = None,
    with_dorks: bool = False,
) -> None:
    """Dispatch ``target`` to the right native module and external tools."""

    # Imported lazily to keep import cycles and startup time low.
    from ..modules import domain as domain_module
    from ..modules import dorks as dorks_module
    from ..modules import email as email_module
    from ..modules import external as external_module
    from ..modules import files as files_module
    from ..modules import ip as ip_module
    from ..modules import phone as phone_module
    from ..modules import username as username_module

    tools = [name for name in (external or []) if name]

    if kind == "username":
        username_module.scan_username(target, engine, categories=categories)
        for tool in tools:
            external_module.run_external(tool, "username", target, engine)
    elif kind == "email":
        email_module.scan_email(target, engine)
        for tool in tools:
            external_module.run_external(tool, "email", target, engine)
    elif kind == "domain":
        domain_module.scan_domain(target, engine, subdomains=subdomains)
        for tool in tools:
            external_module.run_external(tool, "domain", target, engine)
    elif kind == "ip":
        ip_module.scan_ip(target, engine)
    elif kind == "phone":
        phone_module.scan_phone(target, engine)
        for tool in tools:
            external_module.run_external(tool, "phone", target, engine)
    elif kind == "file":
        files_module.scan_file(target, engine)
        for tool in tools:
            external_module.run_external(tool, "file", target, engine)
    else:
        raise ValueError(f"Unsupported target kind: {kind}")

    if with_dorks and kind in ("username", "email", "domain"):
        dorks_module.add_dorks(target, engine, module=kind)
