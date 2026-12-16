"""Email OSINT module: syntax, domain MX/SPF/DMARC, Gravatar, GitHub, and breach checks."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from typing import Any

from sokho.utils import doh_query, fetch_json

EMAIL_SYNTAX_RE = re.compile(r"^[a-zA-Z0-9_.+-]+@([a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)$")

DISPOSABLE_DOMAINS = {
    "mailinator.com",
    "10minutemail.com",
    "guerrillamail.com",
    "tempmail.com",
    "temp-mail.org",
    "yopmail.com",
    "throwawaymail.com",
    "getnada.com",
    "trashmail.com",
    "dispostable.com",
    "sharklasers.com",
}

FREE_PROVIDERS = {
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "icloud.com",
    "proton.me",
    "protonmail.com",
    "aol.com",
    "yandex.com",
    "mail.ru",
}


def _check_gravatar(email_normalized: str) -> dict[str, Any]:
    md5_hash = hashlib.md5(email_normalized.encode("utf-8")).hexdigest()
    sha256_hash = hashlib.sha256(email_normalized.encode("utf-8")).hexdigest()
    data, _ = fetch_json(f"https://en.gravatar.com/{md5_hash}.json", timeout=8)
    if not isinstance(data, dict) or not data.get("entry"):
        return {"found": False, "md5": md5_hash, "sha256": sha256_hash}

    entry = data["entry"][0]
    accounts = [
        {
            "shortname": acc.get("shortname"),
            "username": acc.get("username"),
            "url": acc.get("url"),
        }
        for acc in entry.get("accounts", []) or []
    ]
    return {
        "found": True,
        "md5": md5_hash,
        "sha256": sha256_hash,
        "display_name": entry.get("displayName"),
        "preferred_username": entry.get("preferredUsername"),
        "about": entry.get("aboutMe"),
        "location": entry.get("currentLocation"),
        "profile_url": entry.get("profileUrl"),
        "avatar_url": entry.get("thumbnailUrl"),
        "accounts": accounts,
    }


def _check_github_email(email_normalized: str) -> list[dict[str, Any]]:
    data, _ = fetch_json(
        "https://api.github.com/search/users",
        params={"q": f"{email_normalized} in:email"},
        timeout=8,
    )
    if not isinstance(data, dict):
        return []
    return [
        {
            "username": item.get("login"),
            "url": item.get("html_url"),
            "avatar_url": item.get("avatar_url"),
        }
        for item in (data.get("items") or [])[:5]
    ]


def _check_breaches(email_normalized: str) -> dict[str, Any]:
    breach_info: dict[str, Any] = {"checked": False, "sources": []}
    hibp_key = os.environ.get("HIBP_API_KEY")
    if hibp_key:
        data, err = fetch_json(
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{email_normalized}",
            params={"truncateResponse": "false"},
            headers={"hibp-api-key": hibp_key, "user-agent": "SokhoFinder/2.0"},
            timeout=10,
        )
        breach_info["checked"] = True
        if isinstance(data, list):
            breach_info["hibp_breaches"] = [
                {
                    "name": b.get("Name"),
                    "domain": b.get("Domain"),
                    "breach_date": b.get("BreachDate"),
                    "data_classes": b.get("DataClasses"),
                }
                for b in data
            ]
        elif err == "HTTP 404":
            breach_info["hibp_breaches"] = []
        else:
            breach_info["hibp_error"] = err

    h8mail_bin = shutil.which("h8mail")
    if h8mail_bin:
        try:
            proc = subprocess.run(
                [h8mail_bin, "-t", email_normalized, "--chase", "0"],
                capture_output=True,
                text=True,
                timeout=35,
            )
            breach_info["checked"] = True
            breach_info["h8mail_output"] = proc.stdout.strip()[:2000]
        except Exception as exc:
            breach_info["h8mail_error"] = str(exc)

    if not breach_info["checked"]:
        breach_info["note"] = (
            "Set HIBP_API_KEY environment variable or install h8mail to enable automated breach checks."
        )
    return breach_info


def run_email_osint(email: str, check_breach: bool = False) -> dict[str, Any]:
    """Run comprehensive email OSINT: syntax, MX/SPF/DMARC, Gravatar, GitHub, and breaches."""
    normalized = email.strip().lower()
    match = EMAIL_SYNTAX_RE.match(normalized)
    if not match:
        return {
            "email": email,
            "valid_syntax": False,
            "warning": "Invalid email address syntax.",
        }

    local_part, domain = normalized.split("@", 1)
    mx_records = doh_query(domain, "MX")
    txt_records = doh_query(domain, "TXT")
    dmarc_records = doh_query(f"_dmarc.{domain}", "TXT")

    spf_records = [r for r in txt_records if r.lower().startswith("v=spf1")]
    gravatar = _check_gravatar(normalized)
    github_accounts = _check_github_email(normalized)

    pivots: dict[str, Any] = {
        "username_candidate": local_part,
        "domain": domain,
        "linked_usernames": sorted(
            {
                *[g["username"] for g in github_accounts if g.get("username")],
                *(
                    [gravatar["preferred_username"]]
                    if gravatar.get("preferred_username")
                    else []
                ),
                *[
                    acc["username"]
                    for acc in gravatar.get("accounts", [])
                    if acc.get("username")
                ],
            }
        ),
    }

    result: dict[str, Any] = {
        "email": normalized,
        "valid_syntax": True,
        "local_part": local_part,
        "domain": domain,
        "is_disposable": domain in DISPOSABLE_DOMAINS,
        "is_free_provider": domain in FREE_PROVIDERS,
        "dns_mail": {
            "has_mx": bool(mx_records),
            "mx_records": mx_records,
            "spf": spf_records,
            "dmarc": dmarc_records,
        },
        "gravatar": gravatar,
        "github_accounts": github_accounts,
        "pivots": pivots,
    }

    if check_breach:
        result["breaches"] = _check_breaches(normalized)

    return result
