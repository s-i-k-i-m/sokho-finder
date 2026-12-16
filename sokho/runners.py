"""هماهنگ‌کننده ماژول‌های اجرایی OSINT و اسکن ترکیبی برای Sokho Finder."""

from __future__ import annotations

import concurrent.futures
from pathlib import Path
from typing import Any, Optional

from sokho.correlation import build_intelligence_graph
from sokho.modules.domain import run_domain_recon
from sokho.modules.dorks import generate_dorks
from sokho.modules.email import run_email_osint
from sokho.modules.image import run_image_metadata
from sokho.modules.ip import run_ip_recon
from sokho.modules.phone import run_phone_osint
from sokho.modules.username import _parse_sherlock_stdout, run_username_osint


def run_sherlock(
    target: str,
    sites: Optional[str] = None,
    proxy: Optional[str] = None,
    timeout: int = 10,
    enrich: bool = True,
) -> dict[str, Any]:
    """رابط سازگار با نسخه قبلی برای اجرای OSINT نام کاربری."""
    return run_username_osint(
        target=target,
        sites=sites,
        proxy=proxy,
        timeout=timeout,
        enrich=enrich,
    )


def run_combined_scan(
    user: Optional[str] = None,
    email: Optional[str] = None,
    tel: Optional[str] = None,
    dom: Optional[str] = None,
    ip: Optional[str] = None,
    image_path: Optional[Path] = None,
    passive_only: bool = True,
    scan_ports: bool = False,
    check_breach: bool = False,
    auto_pivot: bool = True,
) -> dict[str, Any]:
    """اجرای موازی ماژول‌های انتخاب‌شده، انجام Auto-Pivot و تولید گراف همبستگی."""
    combined: dict[str, Any] = {}
    tasks: dict[str, concurrent.futures.Future[dict[str, Any]]] = {}

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        if user:
            tasks["username"] = pool.submit(run_username_osint, user)
        if email:
            tasks["email"] = pool.submit(run_email_osint, email, check_breach)
        if tel:
            tasks["phone"] = pool.submit(run_phone_osint, tel)
        if dom:
            tasks["domain"] = pool.submit(run_domain_recon, dom, passive_only)
        if ip:
            tasks["ip"] = pool.submit(run_ip_recon, ip, scan_ports)
        if image_path:
            tasks["image"] = pool.submit(run_image_metadata, image_path)

        for key, fut in tasks.items():
            combined[key] = fut.result()

    # پیگیری خودکار سرنخ‌های تازه کشف‌شده (Auto-Pivot 1-hop)
    if auto_pivot:
        pivoted: dict[str, Any] = {}
        if not email and "username" in combined:
            found_emails = combined["username"].get("pivots", {}).get("emails", [])
            if found_emails:
                pivoted["discovered_email"] = run_email_osint(found_emails[0], check_breach=False)
        if not ip and "domain" in combined:
            found_ips = combined["domain"].get("ips", [])
            if found_ips:
                pivoted["primary_ip"] = run_ip_recon(found_ips[0], scan_ports=False)
        if not dom and "email" in combined:
            em_dom = combined["email"].get("domain")
            if em_dom and not combined["email"].get("is_free_provider"):
                pivoted["email_domain"] = run_domain_recon(em_dom, passive_only=True)
        if pivoted:
            combined["auto_pivots"] = pivoted

    combined["correlation"] = build_intelligence_graph(combined)
    return combined


__all__ = [
    "_parse_sherlock_stdout",
    "generate_dorks",
    "run_combined_scan",
    "run_domain_recon",
    "run_email_osint",
    "run_image_metadata",
    "run_ip_recon",
    "run_phone_osint",
    "run_sherlock",
]
