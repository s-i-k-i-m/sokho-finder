"""ماژول OSINT نام کاربری: Sherlock + استخراج متادیتا و سرنخ از پلتفرم‌ها."""

from __future__ import annotations

import concurrent.futures
import re
import shutil
import subprocess
import sys
from typing import Any, Optional
from urllib.parse import urlparse

import requests

from sokho.utils import DEFAULT_HEADERS, extract_emails, extract_social_links, fetch_json


def _parse_sherlock_stdout(stdout: str) -> list[dict[str, str]]:
    """استخراج پروفایل‌های یافت‌شده از خروجی متنی Sherlock."""
    matches: list[dict[str, str]] = []
    for line in stdout.splitlines():
        line = line.strip()
        if line.startswith("[+]"):
            body = line[3:].strip()
            if ":" in body:
                site, url = body.split(":", 1)
                matches.append(
                    {"site": site.strip(), "url": url.strip(), "status": "یافت شد"}
                )
    return matches


def _enrich_github(target: str, proxy: Optional[str], timeout: int) -> Optional[dict[str, Any]]:
    profile, _ = fetch_json(f"https://api.github.com/users/{target}", timeout=timeout, proxy=proxy)
    if not isinstance(profile, dict) or "login" not in profile:
        return None

    emails: set[str] = set()
    if profile.get("email"):
        emails.add(str(profile["email"]).lower())

    # بررسی رویدادهای عمومی برای یافتن ایمیل در کامیت‌ها
    events, _ = fetch_json(
        f"https://api.github.com/users/{target}/events/public?per_page=15",
        timeout=timeout,
        proxy=proxy,
    )
    if isinstance(events, list):
        for ev in events:
            for commit in ev.get("payload", {}).get("commits", []) or []:
                author = commit.get("author", {})
                em = str(author.get("email", "")).lower()
                if em and "noreply.github.com" not in em and "@" in em:
                    emails.add(em)

    return {
        "platform": "GitHub",
        "url": profile.get("html_url"),
        "name": profile.get("name"),
        "bio": profile.get("bio"),
        "company": profile.get("company"),
        "location": profile.get("location"),
        "blog": profile.get("blog"),
        "twitter": profile.get("twitter_username"),
        "followers": profile.get("followers"),
        "public_repos": profile.get("public_repos"),
        "created_at": profile.get("created_at"),
        "avatar_url": profile.get("avatar_url"),
        "emails": sorted(emails),
    }


def _enrich_gitlab(target: str, proxy: Optional[str], timeout: int) -> Optional[dict[str, Any]]:
    data, _ = fetch_json(
        "https://gitlab.com/api/v4/users",
        timeout=timeout,
        params={"username": target},
        proxy=proxy,
    )
    if not isinstance(data, list) or not data:
        return None
    u = data[0]
    return {
        "platform": "GitLab",
        "url": u.get("web_url"),
        "name": u.get("name"),
        "state": u.get("state"),
        "avatar_url": u.get("avatar_url"),
    }


def _enrich_reddit(target: str, proxy: Optional[str], timeout: int) -> Optional[dict[str, Any]]:
    data, _ = fetch_json(
        f"https://www.reddit.com/user/{target}/about.json",
        timeout=timeout,
        proxy=proxy,
    )
    if not isinstance(data, dict) or "data" not in data:
        return None
    u = data["data"]
    sub = u.get("subreddit") or {}
    return {
        "platform": "Reddit",
        "url": f"https://www.reddit.com/user/{target}",
        "name": sub.get("title") or u.get("name"),
        "bio": sub.get("public_description"),
        "total_karma": u.get("total_karma"),
        "verified": u.get("verified"),
        "created_utc": u.get("created_utc"),
    }


def _enrich_hackernews(target: str, proxy: Optional[str], timeout: int) -> Optional[dict[str, Any]]:
    data, _ = fetch_json(
        f"https://hacker-news.firebaseio.com/v0/user/{target}.json",
        timeout=timeout,
        proxy=proxy,
    )
    if not isinstance(data, dict) or "id" not in data:
        return None
    about = str(data.get("about") or "")
    return {
        "platform": "HackerNews",
        "url": f"https://news.ycombinator.com/user?id={target}",
        "karma": data.get("karma"),
        "created": data.get("created"),
        "bio": about[:300],
        "emails": extract_emails(about),
    }


def _enrich_devto(target: str, proxy: Optional[str], timeout: int) -> Optional[dict[str, Any]]:
    data, _ = fetch_json(
        "https://dev.to/api/users/by_username",
        timeout=timeout,
        params={"url": target},
        proxy=proxy,
    )
    if not isinstance(data, dict) or "username" not in data:
        return None
    return {
        "platform": "Dev.to",
        "url": f"https://dev.to/{target}",
        "name": data.get("name"),
        "bio": data.get("summary"),
        "location": data.get("location"),
        "blog": data.get("website_url"),
        "github": data.get("github_username"),
        "twitter": data.get("twitter_username"),
    }


def _enrich_keybase(target: str, proxy: Optional[str], timeout: int) -> Optional[dict[str, Any]]:
    data, _ = fetch_json(
        "https://keybase.io/_/api/1.0/user/lookup.json",
        timeout=timeout,
        params={"usernames": target},
        proxy=proxy,
    )
    if not isinstance(data, dict):
        return None
    them = data.get("them") or []
    if not them or not them[0]:
        return None
    u = them[0]
    proofs = [
        {
            "type": p.get("proof_type"),
            "nametag": p.get("nametag"),
            "url": p.get("service_url"),
        }
        for p in (u.get("proofs_summary", {}).get("all") or [])
    ]
    profile = u.get("profile") or {}
    return {
        "platform": "Keybase",
        "url": f"https://keybase.io/{target}",
        "name": profile.get("full_name"),
        "bio": profile.get("bio"),
        "location": profile.get("location"),
        "proofs": proofs,
    }


def _enrich_telegram(target: str, proxy: Optional[str], timeout: int) -> Optional[dict[str, Any]]:
    try:
        proxies = {"http": proxy, "https": proxy} if proxy else None
        resp = requests.get(
            f"https://t.me/{target}",
            headers=DEFAULT_HEADERS,
            proxies=proxies,
            timeout=timeout,
        )
        if resp.status_code != 200:
            return None
        html = resp.text
        if 'class="tgme_page_title"' not in html:
            return None
        title_m = re.search(r'class="tgme_page_title"[^>]*><span[^>]*>(.*?)</span>', html, re.S)
        desc_m = re.search(r'class="tgme_page_description"[^>]*>(.*?)</div>', html, re.S)
        title = re.sub(r"<[^>]+>", "", title_m.group(1)).strip() if title_m else target
        desc = re.sub(r"<[^>]+>", " ", desc_m.group(1)).strip() if desc_m else ""
        return {
            "platform": "Telegram",
            "url": f"https://t.me/{target}",
            "name": title,
            "bio": desc[:250],
            "emails": extract_emails(desc),
        }
    except requests.RequestException:
        return None


def enrich_username_profiles(
    target: str,
    proxy: Optional[str] = None,
    timeout: int = 8,
) -> dict[str, Any]:
    """بررسی سریع پلتفرم‌های کلیدی و استخراج متادیتا و سرنخ‌های قابل پیگیری."""
    probes = [
        _enrich_github,
        _enrich_gitlab,
        _enrich_reddit,
        _enrich_hackernews,
        _enrich_devto,
        _enrich_keybase,
        _enrich_telegram,
    ]
    profiles: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(probes)) as pool:
        futures = [pool.submit(fn, target, proxy, timeout) for fn in probes]
        for fut in concurrent.futures.as_completed(futures):
            try:
                res = fut.result()
                if res:
                    profiles.append(res)
            except Exception:
                continue

    discovered_emails: set[str] = set()
    discovered_domains: set[str] = set()
    discovered_names: set[str] = set()
    linked_handles: dict[str, set[str]] = {}

    for prof in profiles:
        if prof.get("name"):
            discovered_names.add(str(prof["name"]).strip())
        for em in prof.get("emails", []) or []:
            discovered_emails.add(em)
        for text_field in ("bio",):
            val = str(prof.get(text_field) or "")
            for em in extract_emails(val):
                discovered_emails.add(em)
            for plat, handles in extract_social_links(val).items():
                linked_handles.setdefault(plat, set()).update(handles)
        if prof.get("twitter"):
            linked_handles.setdefault("twitter", set()).add(str(prof["twitter"]).lstrip("@"))
        if prof.get("github"):
            linked_handles.setdefault("github", set()).add(str(prof["github"]))
        blog = str(prof.get("blog") or "").strip()
        if blog:
            parsed = urlparse(blog if "://" in blog else f"https://{blog}")
            if parsed.netloc:
                discovered_domains.add(parsed.netloc.lower().lstrip("www."))
        for proof in prof.get("proofs", []) or []:
            if proof.get("type") == "dns" and proof.get("nametag"):
                discovered_domains.add(str(proof["nametag"]).lower())

    return {
        "profiles": sorted(profiles, key=lambda p: p["platform"]),
        "pivots": {
            "names": sorted(discovered_names),
            "emails": sorted(discovered_emails),
            "domains": sorted(discovered_domains),
            "linked_handles": {k: sorted(v) for k, v in sorted(linked_handles.items())},
        },
    }


def run_username_osint(
    target: str,
    sites: Optional[str] = None,
    proxy: Optional[str] = None,
    timeout: int = 10,
    enrich: bool = True,
    use_sherlock: bool = True,
) -> dict[str, Any]:
    """اجرای کامل OSINT نام کاربری: هسته Sherlock + غنی‌سازی متادیتا."""
    matches: list[dict[str, str]] = []
    warnings: list[str] = []
    return_code: Optional[int] = None

    if use_sherlock:
        sherlock_bin = shutil.which("sherlock")
        cmd: list[str] = (
            [sherlock_bin]
            if sherlock_bin
            else [sys.executable, "-m", "sherlock_project"]
        )
        cmd.extend([target, "--timeout", str(timeout), "--print-found"])
        if sites:
            for site in [s.strip() for s in sites.split(",") if s.strip()]:
                cmd.extend(["--site", site])
        if proxy:
            cmd.extend(["--proxy", proxy])

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=max(timeout * 4, 45),
            )
            return_code = proc.returncode
            matches = _parse_sherlock_stdout(proc.stdout)
            if proc.returncode != 0 and not matches and proc.stderr:
                warnings.append(proc.stderr.strip().splitlines()[-1])
        except FileNotFoundError:
            warnings.append("پکیج یا دستور sherlock یافت نشد.")
        except subprocess.TimeoutExpired:
            warnings.append("زمان اجرای Sherlock به پایان رسید.")

    enriched_data: dict[str, Any] = {"profiles": [], "pivots": {}}
    if enrich:
        enriched_data = enrich_username_profiles(
            target=target, proxy=proxy, timeout=min(timeout, 10)
        )
        # ادغام پروفایل‌های غنی‌شده در لیست matches اگر در Sherlock نبودند
        seen_sites = {m["site"].lower() for m in matches}
        for prof in enriched_data["profiles"]:
            plat = prof["platform"]
            if plat.lower() not in seen_sites and prof.get("url"):
                matches.append(
                    {"site": plat, "url": str(prof["url"]), "status": "تأیید و غنی‌سازی شد"}
                )

    result: dict[str, Any] = {
        "target": target,
        "matches": matches,
        "match_count": len(matches),
        "enriched_profiles": enriched_data["profiles"],
        "pivots": enriched_data["pivots"],
    }
    if return_code is not None:
        result["return_code"] = return_code
    if warnings:
        result["warning"] = " | ".join(warnings)
    return result
