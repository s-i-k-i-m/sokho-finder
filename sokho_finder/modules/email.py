"""Email OSINT: Gravatar, Keybase, EmailRep and DNS checks.

``holehe`` (if installed) is orchestrated by ``modules.external``.
"""
from __future__ import annotations

import hashlib
import re
from typing import Dict

from ..core.engine import Engine
from ..core.http import fetch, quote
from ..models import (
    BLOCKED,
    ERROR,
    FOUND,
    INFO,
    NOT_FOUND,
    UNKNOWN,
    Finding,
)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")


def _md5(value: str) -> str:
    return hashlib.md5(value.strip().lower().encode("utf-8")).hexdigest()


def _gravatar(address: str, engine: Engine) -> None:
    digest = _md5(address)
    profile_url = f"https://gravatar.com/{digest}"

    profile = fetch(f"{profile_url}.json", timeout=engine.timeout, insecure=False)
    if profile.status == 200:
        payload = profile.json() or {}
        entry = payload.get("entry") if isinstance(payload, dict) else None
        if entry:
            display = ""
            if isinstance(entry, list) and entry and isinstance(entry[0], dict):
                display = str(entry[0].get("displayName") or entry[0].get("preferredUsername") or "")
            engine.add(
                Finding(
                    module="email",
                    target=address,
                    platform="Gravatar profile",
                    status=FOUND,
                    url=profile_url,
                    detail=display or "public Gravatar profile",
                )
            )
        else:
            engine.add(
                Finding(
                    module="email",
                    target=address,
                    platform="Gravatar profile",
                    status=NOT_FOUND,
                    detail="no public profile",
                )
            )
    elif profile.status in (404, 410):
        engine.add(
            Finding(
                module="email",
                target=address,
                platform="Gravatar profile",
                status=NOT_FOUND,
                detail="no public profile",
            )
        )
    else:
        engine.add(
            Finding(
                module="email",
                target=address,
                platform="Gravatar profile",
                status=UNKNOWN,
                detail=f"HTTP {profile.status} {profile.error}".strip(),
            )
        )

    avatar = fetch(
        f"https://secure.gravatar.com/avatar/{digest}?d=404&s=200",
        timeout=engine.timeout,
        insecure=False,
    )
    if avatar.status == 200:
        engine.add(
            Finding(
                module="email",
                target=address,
                platform="Gravatar avatar",
                status=FOUND,
                url=f"https://secure.gravatar.com/avatar/{digest}?s=400",
                detail="avatar exists",
            )
        )
    elif avatar.status in (404, 410):
        engine.add(
            Finding(
                module="email",
                target=address,
                platform="Gravatar avatar",
                status=NOT_FOUND,
                detail="no avatar",
            )
        )


def _keybase(address: str, engine: Engine) -> None:
    response = fetch(
        f"https://keybase.io/_/api/1.0/user/lookup.json?emails={quote(address)}",
        timeout=engine.timeout,
        insecure=False,
    )
    if response.status != 200:
        return
    payload = response.json() or {}
    them = payload.get("them") if isinstance(payload, dict) else None
    if them:
        username = ""
        try:
            username = them[0]["basics"]["username"]
        except (KeyError, IndexError, TypeError):
            pass
        engine.add(
            Finding(
                module="email",
                target=address,
                platform="Keybase",
                status=FOUND,
                url=f"https://keybase.io/{username}" if username else "",
                detail=f"linked to @{username}" if username else "email registered",
            )
        )
    else:
        engine.add(
            Finding(
                module="email",
                target=address,
                platform="Keybase",
                status=NOT_FOUND,
                detail="not registered",
            )
        )


def _emailrep(address: str, engine: Engine) -> None:
    response = fetch(
        f"https://emailrep.io/{quote(address)}",
        timeout=engine.timeout,
        insecure=False,
        headers={"User-Agent": "sokho-finder", "Accept": "application/json"},
    )
    if response.status in (401, 403, 429):
        engine.add(
            Finding(
                module="email",
                target=address,
                platform="EmailRep",
                status=BLOCKED,
                detail=f"HTTP {response.status} | free quota/API key required",
            )
        )
        return
    if response.status != 200:
        engine.add(
            Finding(
                module="email",
                target=address,
                platform="EmailRep",
                status=UNKNOWN,
                detail=f"HTTP {response.status} {response.error}".strip(),
            )
        )
        return

    payload = response.json() or {}
    if not isinstance(payload, dict):
        return
    details: Dict[str, object] = {
        "reputation": payload.get("reputation"),
        "suspicious": payload.get("suspicious"),
        "references": payload.get("references"),
        "profiles": payload.get("profiles"),
        "domain_exists": (payload.get("details") or {}).get("domain_exists"),
        "disposable": (payload.get("details") or {}).get("disposable"),
    }
    summary = " | ".join(f"{key}={value}" for key, value in details.items() if value not in (None, [], ""))
    engine.add(
        Finding(
            module="email",
            target=address,
            platform="EmailRep",
            status=INFO,
            detail=summary[:400] or "no reputation data",
            extra={key: value for key, value in details.items() if value not in (None, [], "")},
        )
    )


def scan_email(address: str, engine: Engine) -> None:
    address = address.strip()

    if not EMAIL_RE.match(address):
        engine.add(
            Finding(
                module="email",
                target=address,
                platform="validation",
                status=ERROR,
                detail="invalid email syntax",
            )
        )
        return

    engine.add(
        Finding(
            module="email",
            target=address,
            platform="validation",
            status=INFO,
            detail="syntax looks valid",
        )
    )

    local_part, domain = address.rsplit("@", 1)

    engine.map(
        lambda check: check(address, engine),
        (_gravatar, _keybase, _emailrep),
    )

    engine.add(
        Finding(
            module="email",
            target=address,
            platform="domain",
            status=INFO,
            detail=f"email domain: {domain}",
            extra={"local_part": local_part, "domain": domain},
        )
    )
    engine.add(
        Finding(
            module="email",
            target=address,
            platform="HaveIBeenPwned",
            status=INFO,
            url=f"https://haveibeenpwned.com/account/{quote(address)}",
            detail="open the link or use the HIBP API key to list breaches",
        )
    )

    # DNS context for the email domain (MX tells you who handles the mail).
    from . import domain as domain_module

    domain_module.dns_records(domain, engine, module="email")
