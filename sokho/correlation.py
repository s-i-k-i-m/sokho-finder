"""موتور همبستگی اطلاعات (Correlation) و ساخت گراف موجودیت‌ها برای Sokho Finder."""

from __future__ import annotations

from typing import Any


def build_intelligence_graph(scan_results: dict[str, Any]) -> dict[str, Any]:
    """تبدیل نتایج تمام ماژول‌ها به گراف ارتباطی، یافته‌های کلیدی و سرنخ‌های بعدی."""
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, str]] = []
    seen_edges: set[tuple[str, str, str]] = set()
    findings: list[dict[str, str]] = []

    def add_node(node_id: str, label: str, ntype: str, meta: str = "") -> None:
        if node_id not in nodes:
            nodes[node_id] = {"id": node_id, "label": label, "type": ntype, "meta": meta}

    def add_edge(src: str, dst: str, relation: str) -> None:
        key = (src, dst, relation)
        if key not in seen_edges and src != dst:
            seen_edges.add(key)
            edges.append({"source": src, "target": dst, "relation": relation})

    # 1. نام کاربری
    u_data = scan_results.get("username")
    if isinstance(u_data, dict) and u_data.get("target"):
        uname = u_data["target"]
        u_id = f"user:{uname}"
        add_node(u_id, uname, "username", f"{u_data.get('match_count', 0)} پروفایل")

        for m in u_data.get("matches", [])[:25]:
            site = m.get("site")
            if site:
                p_id = f"profile:{site}:{uname}"
                add_node(p_id, f"{site}/{uname}", "profile", m.get("url", ""))
                add_edge(u_id, p_id, "has_account")

        piv = u_data.get("pivots", {})
        for em in piv.get("emails", []):
            e_id = f"email:{em}"
            add_node(e_id, em, "email", "استخراج از پروفایل")
            add_edge(u_id, e_id, "exposed_email")
            findings.append({"severity": "medium", "title": f"افشای ایمیل مرتبط با {uname}", "detail": em})
        for dom in piv.get("domains", []):
            d_id = f"domain:{dom}"
            add_node(d_id, dom, "domain", "وب‌سایت/لینک پروفایل")
            add_edge(u_id, d_id, "links_to")

    # 2. ایمیل
    em_data = scan_results.get("email")
    if isinstance(em_data, dict) and em_data.get("email"):
        em = em_data["email"]
        e_id = f"email:{em}"
        add_node(e_id, em, "email", "بررسی ایمیل")
        dom = em_data.get("domain")
        if dom:
            d_id = f"domain:{dom}"
            add_node(d_id, dom, "domain")
            add_edge(e_id, d_id, "belongs_to")

        grav = em_data.get("gravatar", {})
        if grav.get("found"):
            gname = grav.get("display_name") or grav.get("preferred_username") or "Gravatar"
            g_id = f"person:{gname}"
            add_node(g_id, gname, "person", grav.get("location") or "")
            add_edge(e_id, g_id, "gravatar_identity")
            findings.append({"severity": "info", "title": "پروفایل Gravatar یافت شد", "detail": gname})

        for gh in em_data.get("github_accounts", []):
            gh_user = gh.get("username")
            if gh_user:
                gh_id = f"user:{gh_user}"
                add_node(gh_id, gh_user, "username", "GitHub")
                add_edge(e_id, gh_id, "linked_github")

        if em_data.get("is_disposable"):
            findings.append({"severity": "low", "title": "ایمیل یک‌بارمصرف (Disposable)", "detail": em})

    # 3. تلفن
    ph_data = scan_results.get("phone")
    if isinstance(ph_data, dict) and ph_data.get("e164"):
        num = ph_data["e164"]
        p_id = f"phone:{num}"
        add_node(p_id, num, "phone", f"{ph_data.get('country', '')} | {ph_data.get('carrier', '')}")

    # 4. دامنه
    dom_data = scan_results.get("domain")
    if isinstance(dom_data, dict) and dom_data.get("domain"):
        dom = dom_data["domain"]
        d_id = f"domain:{dom}"
        add_node(d_id, dom, "domain", f"{len(dom_data.get('subdomains', []))} زیردامنه")
        for ip in dom_data.get("ips", []):
            ip_id = f"ip:{ip}"
            add_node(ip_id, ip, "ip")
            add_edge(d_id, ip_id, "resolves_to")
        for sub in dom_data.get("subdomains", [])[:20]:
            s_id = f"domain:{sub}"
            add_node(s_id, sub, "subdomain")
            add_edge(s_id, d_id, "subdomain_of")

        em_sec = dom_data.get("email_security", {})
        if em_sec.get("grade") == "F":
            findings.append({
                "severity": "medium",
                "title": f"ضعف امنیت ایمیل دامنه {dom} (Grade F)",
                "detail": "رکوردهای SPF/DMARC کامل نیستند و امکان Spoofing وجود دارد.",
            })

        http_info = dom_data.get("http", {})
        missing_sec = http_info.get("security_headers_missing", [])
        if len(missing_sec) >= 4:
            findings.append({
                "severity": "low",
                "title": f"کمبود هدرهای امنیتی HTTP در {dom}",
                "detail": ", ".join(missing_sec[:5]),
            })
        for ex_em in http_info.get("extracted_emails", []):
            ex_id = f"email:{ex_em}"
            add_node(ex_id, ex_em, "email", "استخراج از صفحه وب")
            add_edge(d_id, ex_id, "publishes_email")

    # 5. آدرس IP
    ip_data = scan_results.get("ip")
    if isinstance(ip_data, dict) and ip_data.get("ip"):
        ip = ip_data["ip"]
        ip_id = f"ip:{ip}"
        geo = ip_data.get("geo", {})
        add_node(ip_id, ip, "ip", f"{geo.get('country', '')} | {geo.get('asn', '')}")
        if geo.get("asn"):
            asn_id = f"org:{geo['asn']}"
            add_node(asn_id, str(geo["asn"]), "org", str(geo.get("isp") or ""))
            add_edge(ip_id, asn_id, "announced_by")
        risky = [p["port"] for p in ip_data.get("open_ports", []) if p["port"] in (21, 22, 25, 445, 3306, 3389, 5432, 6379)]
        if risky:
            findings.append({
                "severity": "high",
                "title": f"پورت‌های حساس باز روی {ip}",
                "detail": f"Ports: {', '.join(map(str, risky))}",
            })

    # 6. متادیتای تصویر
    img_data = scan_results.get("image")
    if isinstance(img_data, dict) and img_data.get("exists"):
        fname = img_data.get("filename", "image")
        img_id = f"file:{fname}"
        add_node(img_id, fname, "file", f"{img_data.get('size_bytes', 0)} bytes")
        gps = img_data.get("gps", {})
        if gps.get("latitude") is not None:
            loc_label = f"{gps['latitude']}, {gps['longitude']}"
            loc_id = f"geo:{loc_label}"
            add_node(loc_id, loc_label, "location", gps.get("maps_url", ""))
            add_edge(img_id, loc_id, "exif_gps")
            findings.append({
                "severity": "high",
                "title": f"مختصات GPS در متادیتای فایل {fname}",
                "detail": gps.get("maps_url", loc_label),
            })

    # محاسبه امتیاز کلی سطح تماس (Exposure Score)
    weights = {"high": 25, "medium": 15, "low": 7, "info": 3}
    exposure_score = min(100, sum(weights.get(f["severity"], 5) for f in findings) + min(20, len(nodes)))

    return {
        "nodes": list(nodes.values()),
        "edges": edges,
        "findings": findings,
        "stats": {
            "node_count": len(nodes),
            "edge_count": len(edges),
            "finding_count": len(findings),
            "exposure_score": exposure_score,
        },
    }
