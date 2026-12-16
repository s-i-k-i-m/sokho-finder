"""Smart OSINT dork query generator across search engines and specialized platforms."""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import quote_plus


def detect_target_type(target: str) -> str:
    """Auto-detect target type (email, ip, phone, domain, username)."""
    val = target.strip()
    if "@" in val and "." in val.split("@", 1)[1]:
        return "email"
    try:
        ipaddress.ip_address(val)
        return "ip"
    except ValueError:
        pass
    if re.fullmatch(r"\+?[\d\s\-()]{7,20}", val):
        return "phone"
    if "." in val and " " not in val:
        return "domain"
    return "username"


def _google_url(query: str) -> str:
    return f"https://www.google.com/search?q={quote_plus(query)}"


def generate_dorks(target: str, target_type: str = "auto") -> dict[str, Any]:
    """Generate categorized OSINT dork queries and URLs for a target."""
    resolved_type = detect_target_type(target) if target_type == "auto" else target_type.lower()
    dorks: list[dict[str, str]] = []

    if resolved_type == "domain":
        dorks = [
            {"engine": "Google", "label": "Sensitive config & backup files", "query": f"site:{target} ext:env OR ext:yml OR ext:xml OR ext:conf OR ext:sql OR ext:bak", "url": _google_url(f"site:{target} ext:env OR ext:yml OR ext:xml OR ext:conf OR ext:sql OR ext:bak")},
            {"engine": "Google", "label": "Public documents (PDF/DOCX/XLSX)", "query": f"site:{target} filetype:pdf OR filetype:docx OR filetype:xlsx", "url": _google_url(f"site:{target} filetype:pdf OR filetype:docx OR filetype:xlsx")},
            {"engine": "Google", "label": "Login & admin panels", "query": f"site:{target} inurl:login OR inurl:admin OR inurl:dashboard", "url": _google_url(f"site:{target} inurl:login OR inurl:admin OR inurl:dashboard")},
            {"engine": "Google", "label": "Open directory listings", "query": f'site:{target} intitle:"index of"', "url": _google_url(f'site:{target} intitle:"index of"')},
            {"engine": "GitHub", "label": "Code & leaked secrets on GitHub", "query": f'"{target}"', "url": f"https://github.com/search?q={quote_plus(target)}&type=code"},
            {"engine": "Shodan", "label": "Exposed services & ports", "query": f"hostname:{target}", "url": f"https://www.shodan.io/search?query={quote_plus(f'hostname:{target}')}"},
            {"engine": "crt.sh", "label": "Certificate transparency logs", "query": f"%.{target}", "url": f"https://crt.sh/?q={quote_plus(f'%.{target}')}"},
        ]
    elif resolved_type == "email":
        local = target.split("@", 1)[0]
        dorks = [
            {"engine": "Google", "label": "Exact email mentions", "query": f'"{target}"', "url": _google_url(f'"{target}"')},
            {"engine": "Google", "label": "Pastebin leaks & dumps", "query": f'site:pastebin.com "{target}"', "url": _google_url(f'site:pastebin.com "{target}"')},
            {"engine": "GitHub", "label": "Commits referencing email", "query": f'"{target}"', "url": f"https://github.com/search?q={quote_plus(target)}&type=commits"},
            {"engine": "Google", "label": "Local-part across social profiles", "query": f'"{local}" (site:github.com OR site:linkedin.com OR site:x.com)', "url": _google_url(f'"{local}" (site:github.com OR site:linkedin.com OR site:x.com)')},
        ]
    elif resolved_type == "phone":
        digits = re.sub(r"\D", "", target)
        dorks = [
            {"engine": "Google", "label": "International & raw digits", "query": f'"{target}" OR "{digits}"', "url": _google_url(f'"{target}" OR "{digits}"')},
            {"engine": "Google", "label": "Social media & listings", "query": f'"{digits}" (site:instagram.com OR site:t.me OR site:facebook.com)', "url": _google_url(f'"{digits}" (site:instagram.com OR site:t.me OR site:facebook.com)')},
            {"engine": "WhatsApp", "label": "Direct WhatsApp link", "query": f"wa.me/{digits}", "url": f"https://wa.me/{digits}"},
            {"engine": "Telegram", "label": "Direct Telegram link", "query": f"t.me/+{digits}", "url": f"https://t.me/+{digits}"},
        ]
    elif resolved_type == "ip":
        dorks = [
            {"engine": "Shodan", "label": "Shodan host profile", "query": f"ip:{target}", "url": f"https://www.shodan.io/host/{target}"},
            {"engine": "Censys", "label": "Censys host lookup", "query": target, "url": f"https://search.censys.io/hosts/{target}"},
            {"engine": "VirusTotal", "label": "VirusTotal IP reputation", "query": target, "url": f"https://www.virustotal.com/gui/ip-address/{target}"},
            {"engine": "Google", "label": "Web mentions of IP", "query": f'"{target}"', "url": _google_url(f'"{target}"')},
        ]
    else:
        dorks = [
            {"engine": "Google", "label": "Public footprint of username", "query": f'"{target}"', "url": _google_url(f'"{target}"')},
            {"engine": "Google", "label": "Pastes & gists", "query": f'"{target}" (site:pastebin.com OR site:gist.github.com)', "url": _google_url(f'"{target}" (site:pastebin.com OR site:gist.github.com)')},
            {"engine": "GitHub", "label": "GitHub user lookup", "query": target, "url": f"https://github.com/search?q={quote_plus(target)}&type=users"},
            {"engine": "Google", "label": "Social & forum profiles", "query": f'inurl:"{target}" (site:reddit.com OR site:x.com OR site:instagram.com OR site:t.me)', "url": _google_url(f'inurl:"{target}" (site:reddit.com OR site:x.com OR site:instagram.com OR site:t.me)')},
        ]

    return {
        "target": target,
        "detected_type": resolved_type,
        "dorks": dorks,
    }
