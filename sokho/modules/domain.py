"""ماژول OSINT دامنه: DNS، امنیت ایمیل، RDAP، شفافیت گواهی (crt.sh)، SSL و آنالیز HTTP."""

from __future__ import annotations

import concurrent.futures
import re
import shutil
import socket
import ssl
import subprocess
from typing import Any

import requests

from sokho.utils import DEFAULT_HEADERS, doh_query, extract_emails, extract_social_links, fetch_json

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]


def _audit_email_security(txt_records: list[str], dmarc_records: list[str]) -> dict[str, Any]:
    spf = [r for r in txt_records if r.lower().startswith("v=spf1")]
    dmarc = [r for r in dmarc_records if r.lower().startswith("v=dmarc1")]

    score = 0
    if spf:
        score += 40
        if any("-all" in r.lower() for r in spf):
            score += 10
        elif any("~all" in r.lower() for r in spf):
            score += 5
    if dmarc:
        score += 35
        if any("p=reject" in r.lower() for r in dmarc):
            score += 15
        elif any("p=quarantine" in r.lower() for r in dmarc):
            score += 10

    grade = "A" if score >= 85 else "B" if score >= 65 else "C" if score >= 40 else "F"
    return {
        "spf": spf,
        "dmarc": dmarc,
        "score": score,
        "grade": grade,
    }


def _fetch_rdap(domain: str) -> dict[str, Any]:
    data, err = fetch_json(f"https://rdap.org/domain/{domain}", timeout=10)
    if not isinstance(data, dict):
        return {"error": err} if err else {}

    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", []) or []}
    registrar = None
    for ent in data.get("entities", []) or []:
        if "registrar" in (ent.get("roles") or []):
            vcard = ent.get("vcardArray") or []
            if len(vcard) > 1:
                for item in vcard[1]:
                    if item and item[0] == "fn":
                        registrar = item[3]
                        break
    nameservers = [
        str(ns.get("ldhName")).lower()
        for ns in (data.get("nameservers") or [])
        if ns.get("ldhName")
    ]
    return {
        "registrar": registrar or "-",
        "status": data.get("status", []),
        "created": events.get("registration"),
        "updated": events.get("last changed"),
        "expires": events.get("expiration"),
        "nameservers": sorted(set(nameservers)),
    }


def _fetch_crtsh_subdomains(domain: str) -> list[str]:
    data, _ = fetch_json(
        "https://crt.sh/",
        params={"q": f"%.{domain}", "output": "json"},
        timeout=15,
    )
    if not isinstance(data, list):
        return []
    subs: set[str] = set()
    suffix = f".{domain.lower()}"
    for row in data:
        name_val = str(row.get("name_value") or "")
        for candidate in name_val.splitlines():
            clean = candidate.strip().lower().lstrip("*.")
            if clean == domain.lower() or clean.endswith(suffix):
                subs.add(clean)
    return sorted(subs)


def _fetch_wayback(domain: str) -> dict[str, Any]:
    data, _ = fetch_json(
        "https://archive.org/wayback/available",
        params={"url": domain},
        timeout=8,
    )
    if not isinstance(data, dict):
        return {"archived": False}
    closest = (data.get("archived_snapshots") or {}).get("closest")
    if not closest:
        return {"archived": False}
    return {
        "archived": bool(closest.get("available")),
        "timestamp": closest.get("timestamp"),
        "url": closest.get("url"),
    }


def _get_ssl_info(domain: str) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    with ctx.wrap_socket(socket.socket(), server_hostname=domain) as sock:
        sock.settimeout(6)
        sock.connect((domain, 443))
        cert = sock.getpeercert() or {}
        tls_version = sock.version()
    issuer = dict(x[0] for x in cert.get("issuer", []))
    subject = dict(x[0] for x in cert.get("subject", []))
    sans = [val for typ, val in (cert.get("subjectAltName") or []) if typ == "DNS"]
    return {
        "common_name": subject.get("commonName", "-"),
        "issuer": issuer.get("organizationName") or issuer.get("commonName") or "-",
        "not_before": str(cert.get("notBefore", "-")),
        "not_after": str(cert.get("notAfter", "-")),
        "tls_version": tls_version,
        "san_domains": sorted(set(sans)),
    }


def _inspect_http(domain: str) -> dict[str, Any]:
    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}"
        try:
            resp = requests.get(url, headers=DEFAULT_HEADERS, timeout=8, allow_redirects=True)
            headers = resp.headers
            html = resp.text[:150_000]
            title_m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
            title = re.sub(r"\s+", " ", title_m.group(1)).strip() if title_m else "-"

            present_sec = [h for h in SECURITY_HEADERS if h in headers]
            missing_sec = [h for h in SECURITY_HEADERS if h not in headers]

            tech: list[str] = []
            server = headers.get("Server")
            if server:
                tech.append(server)
            powered = headers.get("X-Powered-By")
            if powered:
                tech.append(powered)
            lower_html = html.lower()
            for marker, label in (
                ("wp-content", "WordPress"),
                ("__next", "Next.js"),
                ("react", "React"),
                ("cloudflare", "Cloudflare"),
                ("shopify", "Shopify"),
                ("laravel", "Laravel"),
            ):
                if marker in lower_html and label not in tech:
                    tech.append(label)

            # بررسی robots.txt
            has_robots = False
            try:
                rob = requests.get(f"{scheme}://{domain}/robots.txt", headers=DEFAULT_HEADERS, timeout=4)
                has_robots = rob.status_code == 200 and len(rob.text.strip()) > 0
            except requests.RequestException:
                pass

            return {
                "final_url": resp.url,
                "status_code": resp.status_code,
                "title": title[:140],
                "server": server or "-",
                "technologies": tech,
                "security_headers_present": present_sec,
                "security_headers_missing": missing_sec,
                "has_robots_txt": has_robots,
                "extracted_emails": extract_emails(html),
                "extracted_social": extract_social_links(html),
            }
        except requests.RequestException:
            continue
    return {}


def run_domain_recon(target: str, passive_only: bool = True) -> dict[str, Any]:
    """شناسایی کامل دامنه: DNS، امنیت ایمیل، RDAP، crt.sh، Wayback و بررسی اکتیو SSL/HTTP."""
    clean_domain = target.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    result: dict[str, Any] = {
        "domain": clean_domain,
        "passive_only": passive_only,
        "ips": [],
        "dns": {},
        "email_security": {},
        "rdap": {},
        "wayback": {},
        "ssl": {},
        "http": {},
        "subdomains": [],
        "pivots": {"emails": [], "ips": [], "social": {}, "san_domains": []},
    }

    # استعلام موازی منابع پسیو
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        f_a = pool.submit(doh_query, clean_domain, "A")
        f_aaaa = pool.submit(doh_query, clean_domain, "AAAA")
        f_mx = pool.submit(doh_query, clean_domain, "MX")
        f_ns = pool.submit(doh_query, clean_domain, "NS")
        f_txt = pool.submit(doh_query, clean_domain, "TXT")
        f_dmarc = pool.submit(doh_query, f"_dmarc.{clean_domain}", "TXT")
        f_rdap = pool.submit(_fetch_rdap, clean_domain)
        f_crt = pool.submit(_fetch_crtsh_subdomains, clean_domain)
        f_wayback = pool.submit(_fetch_wayback, clean_domain)

        a_recs = f_a.result()
        aaaa_recs = f_aaaa.result()
        mx_recs = f_mx.result()
        ns_recs = f_ns.result()
        txt_recs = f_txt.result()
        dmarc_recs = f_dmarc.result()
        result["rdap"] = f_rdap.result()
        subdomains = set(f_crt.result())
        result["wayback"] = f_wayback.result()

    if not a_recs:
        try:
            _, _, ips = socket.gethostbyname_ex(clean_domain)
            a_recs = sorted(set(ips))
        except socket.gaierror as exc:
            result["warning"] = f"خطا در رزولوشن DNS: {exc}"

    result["ips"] = sorted(set(a_recs))
    result["dns"] = {
        "A": sorted(set(a_recs)),
        "AAAA": sorted(set(aaaa_recs)),
        "MX": sorted(set(mx_recs)),
        "NS": sorted(set(ns_recs)),
        "TXT": sorted(set(txt_recs)),
    }
    result["email_security"] = _audit_email_security(txt_recs, dmarc_recs)

    subfinder_bin = shutil.which("subfinder")
    if subfinder_bin:
        try:
            proc = subprocess.run(
                [subfinder_bin, "-d", clean_domain, "-silent"],
                capture_output=True,
                text=True,
                timeout=45,
            )
            for line in proc.stdout.splitlines():
                if line.strip():
                    subdomains.add(line.strip().lower())
        except Exception as exc:
            result["warning"] = f"خطا در اجرای subfinder: {exc}"

    result["subdomains"] = sorted(subdomains)

    if not passive_only:
        try:
            result["ssl"] = _get_ssl_info(clean_domain)
        except Exception:
            result["ssl"] = {}
        result["http"] = _inspect_http(clean_domain)

    # استخراج سرنخ‌های قابل پیگیری (Pivots)
    result["pivots"] = {
        "ips": result["ips"],
        "emails": result["http"].get("extracted_emails", []),
        "social": result["http"].get("extracted_social", {}),
        "san_domains": result["ssl"].get("san_domains", []),
    }
    return result
