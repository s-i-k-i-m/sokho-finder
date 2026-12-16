"""ماژول تولید هوشمند OSINT Dork برای موتورهای جستجو و پلتفرم‌های تخصصی."""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import quote_plus


def detect_target_type(target: str) -> str:
    """تشخیص خودکار نوع ورودی (email, ip, phone, domain, username)."""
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
    """تولید دسته‌بندی‌شده کوئری‌های OSINT برای هدف."""
    resolved_type = detect_target_type(target) if target_type == "auto" else target_type.lower()
    dorks: list[dict[str, str]] = []

    if resolved_type == "domain":
        dorks = [
            {"engine": "Google", "label": "فایل‌های حساس و کانفیگ", "query": f"site:{target} ext:env OR ext:yml OR ext:xml OR ext:conf OR ext:sql OR ext:bak", "url": _google_url(f"site:{target} ext:env OR ext:yml OR ext:xml OR ext:conf OR ext:sql OR ext:bak")},
            {"engine": "Google", "label": "اسناد عمومی (PDF/DOCX/XLSX)", "query": f"site:{target} filetype:pdf OR filetype:docx OR filetype:xlsx", "url": _google_url(f"site:{target} filetype:pdf OR filetype:docx OR filetype:xlsx")},
            {"engine": "Google", "label": "صفحات لاگین و پنل مدیریت", "query": f"site:{target} inurl:login OR inurl:admin OR inurl:dashboard", "url": _google_url(f"site:{target} inurl:login OR inurl:admin OR inurl:dashboard")},
            {"engine": "Google", "label": "Directory Listing باز", "query": f'site:{target} intitle:"index of"', "url": _google_url(f'site:{target} intitle:"index of"')},
            {"engine": "GitHub", "label": "کدها و توکن‌های مرتبط در GitHub", "query": f'"{target}"', "url": f"https://github.com/search?q={quote_plus(target)}&type=code"},
            {"engine": "Shodan", "label": "سرویس‌ها و پورت‌های باز در Shodan", "query": f"hostname:{target}", "url": f"https://www.shodan.io/search?query={quote_plus(f'hostname:{target}')}"},
            {"engine": "crt.sh", "label": "گواهی‌های SSL دامنه", "query": f"%.{target}", "url": f"https://crt.sh/?q={quote_plus(f'%.{target}')}"},
        ]
    elif resolved_type == "email":
        local = target.split("@", 1)[0]
        dorks = [
            {"engine": "Google", "label": "تطبیق دقیق ایمیل در وب", "query": f'"{target}"', "url": _google_url(f'"{target}"')},
            {"engine": "Google", "label": "پست‌ها و سایت‌های Pastebin", "query": f'site:pastebin.com "{target}"', "url": _google_url(f'site:pastebin.com "{target}"')},
            {"engine": "GitHub", "label": "کامیت‌ها و کدهای مرتبط", "query": f'"{target}"', "url": f"https://github.com/search?q={quote_plus(target)}&type=commits"},
            {"engine": "Google", "label": "جستجوی بخش کاربری ایمیل در شبکه‌ها", "query": f'"{local}" (site:github.com OR site:linkedin.com OR site:x.com)', "url": _google_url(f'"{local}" (site:github.com OR site:linkedin.com OR site:x.com)')},
        ]
    elif resolved_type == "phone":
        digits = re.sub(r"\D", "", target)
        dorks = [
            {"engine": "Google", "label": "جستجوی فرمت بین‌المللی و عددی", "query": f'"{target}" OR "{digits}"', "url": _google_url(f'"{target}" OR "{digits}"')},
            {"engine": "Google", "label": "جستجو در آگهی‌ها و شبکه‌های اجتماعی", "query": f'"{digits}" (site:instagram.com OR site:t.me OR site:facebook.com)', "url": _google_url(f'"{digits}" (site:instagram.com OR site:t.me OR site:facebook.com)')},
            {"engine": "WhatsApp", "label": "لینک مستقیم واتس‌اپ", "query": f"wa.me/{digits}", "url": f"https://wa.me/{digits}"},
            {"engine": "Telegram", "label": "لینک مستقیم تلگرام", "query": f"t.me/+{digits}", "url": f"https://t.me/+{digits}"},
        ]
    elif resolved_type == "ip":
        dorks = [
            {"engine": "Shodan", "label": "پروفایل کامل IP در Shodan", "query": f"ip:{target}", "url": f"https://www.shodan.io/host/{target}"},
            {"engine": "Censys", "label": "اطلاعات هاست در Censys", "query": target, "url": f"https://search.censys.io/hosts/{target}"},
            {"engine": "VirusTotal", "label": "سابقه امنیتی IP", "query": target, "url": f"https://www.virustotal.com/gui/ip-address/{target}"},
            {"engine": "Google", "label": "اشاره به IP در وب", "query": f'"{target}"', "url": _google_url(f'"{target}"')},
        ]
    else:  # username
        dorks = [
            {"engine": "Google", "label": "ردپای عمومی نام کاربری", "query": f'"{target}"', "url": _google_url(f'"{target}"')},
            {"engine": "Google", "label": "پست‌ها و کدهای لو رفته", "query": f'"{target}" (site:pastebin.com OR site:gist.github.com)', "url": _google_url(f'"{target}" (site:pastebin.com OR site:gist.github.com)')},
            {"engine": "GitHub", "label": "کدها و ریپازیتوری‌ها", "query": target, "url": f"https://github.com/search?q={quote_plus(target)}&type=users"},
            {"engine": "Google", "label": "شبکه‌های اجتماعی و فروم‌ها", "query": f'inurl:"{target}" (site:reddit.com OR site:x.com OR site:instagram.com OR site:t.me)', "url": _google_url(f'inurl:"{target}" (site:reddit.com OR site:x.com OR site:instagram.com OR site:t.me)')},
        ]

    return {
        "target": target,
        "detected_type": resolved_type,
        "dorks": dorks,
    }
