"""Multi-format reporter (Rich Terminal / JSON / Markdown / HTML) for Sokho Finder."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.tree import Tree

from sokho.html_report import render_html_dossier


def build_report(mode: str, target: str, results: dict[str, Any]) -> dict[str, Any]:
    """Build standard report envelope."""
    return {
        "tool": "Sokho Finder",
        "version": "2.0.0",
        "mode": mode,
        "target": target,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "results": results,
    }


def save_json_report(report: dict[str, Any], output_path: Path) -> Path:
    """Save report as formatted JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return output_path


def save_markdown_report(report: dict[str, Any], output_path: Path) -> Path:
    """Save report in Markdown format."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        f"# Sokho Finder OSINT Report — `{report.get('target')}`",
        "",
        f"- **Mode:** `{report.get('mode')}`",
        f"- **Generated At:** `{report.get('generated_at')}`",
        "",
    ]
    corr = report.get("results", {}).get("correlation", {})
    if corr:
        stats = corr.get("stats", {})
        lines.extend([
            "## Intelligence Summary",
            f"- **Exposure Score:** {stats.get('exposure_score', 0)}/100",
            f"- **Entities:** {stats.get('node_count', 0)} | **Relations:** {stats.get('edge_count', 0)}",
            "",
            "### Key Findings",
        ])
        for f in corr.get("findings", []):
            lines.append(f"- **[{f.get('severity', 'info').upper()}]** {f.get('title')} — `{f.get('detail')}`")
        lines.append("")

    lines.extend([
        "## Raw Results",
        "```json",
        json.dumps(report.get("results", {}), ensure_ascii=False, indent=2),
        "```",
    ])
    output_path.write_text("\n".join(lines), encoding="utf-8")
    return output_path


def save_html_report(report: dict[str, Any], output_path: Path) -> Path:
    """Save standalone interactive HTML dashboard."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_html_dossier(report), encoding="utf-8")
    return output_path


def export_report(
    report: dict[str, Any], output_path: Path, fmt: str = "json"
) -> list[Path]:
    """Export report in the requested format (json | md | html | all)."""
    fmt_clean = fmt.lower().strip()
    saved: list[Path] = []
    if fmt_clean == "all":
        stem = output_path.with_suffix("")
        saved.append(save_json_report(report, stem.with_suffix(".json")))
        saved.append(save_markdown_report(report, stem.with_suffix(".md")))
        saved.append(save_html_report(report, stem.with_suffix(".html")))
    elif fmt_clean == "md":
        saved.append(save_markdown_report(report, output_path))
    elif fmt_clean == "html":
        saved.append(save_html_report(report, output_path))
    else:
        saved.append(save_json_report(report, output_path))
    return saved


def render_username_results(console: Console, target: str, data: dict[str, Any]) -> None:
    """Render username search results and enriched metadata."""
    matches = data.get("matches", [])
    table = Table(title=f"Matched Profiles for '{target}' ({len(matches)})")
    table.add_column("Platform", style="bold magenta")
    table.add_column("URL", style="cyan")
    table.add_column("Status", style="green")

    for item in matches:
        table.add_row(str(item.get("site", "-")), str(item.get("url", "-")), str(item.get("status", "Found")))

    if matches:
        console.print(table)
    else:
        console.print(Panel("No active profiles found.", border_style="yellow"))

    enriched = data.get("enriched_profiles", [])
    if enriched:
        e_table = Table(title="Enriched Profile Metadata")
        e_table.add_column("Platform", style="bold cyan")
        e_table.add_column("Name", style="white")
        e_table.add_column("Bio / Summary", style="dim")
        e_table.add_column("Key Details", style="green")
        for prof in enriched:
            details = []
            if prof.get("location"):
                details.append(f"Loc: {prof['location']}")
            if prof.get("company"):
                details.append(f"Co: {prof['company']}")
            if prof.get("emails"):
                details.append(f"Emails: {', '.join(prof['emails'])}")
            if prof.get("blog"):
                details.append(f"Web: {prof['blog']}")
            e_table.add_row(
                str(prof.get("platform", "-")),
                str(prof.get("name") or "-"),
                str(prof.get("bio") or "-")[:60],
                " | ".join(details) or "-",
            )
        console.print(e_table)

    pivots = data.get("pivots", {})
    if any(pivots.values()):
        console.print(Panel(json.dumps(pivots, ensure_ascii=False, indent=2), title="Discovered Pivots", border_style="magenta"))

    if data.get("warning"):
        console.print(f"[bold yellow]Warning:[/bold yellow] {data['warning']}")


def render_email_results(console: Console, email: str, data: dict[str, Any]) -> None:
    """Render email OSINT results."""
    if not data.get("valid_syntax"):
        console.print(f"[bold red]Error:[/bold red] {data.get('warning', 'Invalid email address.')}")
        return

    dns_mail = data.get("dns_mail", {})
    table = Table(title=f"Email Analysis for '{email}'")
    table.add_column("Attribute", style="bold cyan")
    table.add_column("Value / Status", style="white")
    table.add_row("Domain", str(data.get("domain", "-")))
    table.add_row("Disposable", "Yes" if data.get("is_disposable") else "No")
    table.add_row("Free Provider", "Yes" if data.get("is_free_provider") else "No (Corporate/Custom)")
    table.add_row("MX Records", ", ".join(dns_mail.get("mx_records", [])) or "None")
    table.add_row("SPF", "Present" if dns_mail.get("spf") else "Missing")
    table.add_row("DMARC", "Present" if dns_mail.get("dmarc") else "Missing")

    grav = data.get("gravatar", {})
    table.add_row("Gravatar", f"Found ({grav.get('display_name') or '-'})" if grav.get("found") else "Not found")
    gh = data.get("github_accounts", [])
    table.add_row("Linked GitHub", ", ".join(g["username"] for g in gh) or "None")
    console.print(table)

    if data.get("breaches"):
        console.print(Panel(json.dumps(data["breaches"], ensure_ascii=False, indent=2), title="Breach Check", border_style="red"))


def render_phone_results(console: Console, number: str, data: dict[str, Any]) -> None:
    """Render phone analysis results."""
    table = Table(title=f"Phone Analysis for '{number}'")
    table.add_column("Field", style="bold cyan")
    table.add_column("Value", style="white")

    fields = [
        ("Valid", "Yes" if data.get("valid") else "No / Unknown"),
        ("Engine", data.get("engine", "-")),
        ("E.164", data.get("e164", "-")),
        ("International", data.get("international", "-")),
        ("Country / Region", data.get("country", "-")),
        ("Carrier", data.get("carrier", "-")),
        ("Line Type", data.get("line_type", "-")),
        ("Timezones", ", ".join(data.get("timezones", [])) or "-"),
    ]
    for key, val in fields:
        table.add_row(key, str(val))
    console.print(table)

    links = data.get("messaging_links", {})
    if links:
        ltable = Table(title="Messaging & Lookup Links")
        ltable.add_column("Service", style="bold green")
        ltable.add_column("URL", style="cyan")
        for k, v in links.items():
            ltable.add_row(k, v)
        console.print(ltable)

    if data.get("social"):
        console.print(Panel(json.dumps(data["social"], ensure_ascii=False, indent=2), title="Platform Check", border_style="blue"))
    if data.get("warning"):
        console.print(f"[bold yellow]Warning:[/bold yellow] {data['warning']}")


def render_domain_results(console: Console, target: str, data: dict[str, Any]) -> None:
    """Render domain reconnaissance results."""
    table = Table(title=f"Domain Intelligence for '{data.get('domain', target)}'")
    table.add_column("Section", style="bold cyan")
    table.add_column("Details", style="white")

    table.add_row("IP Addresses", ", ".join(data.get("ips", [])) or "-")
    dns = data.get("dns", {})
    table.add_row("MX Records", ", ".join(dns.get("MX", [])) or "-")
    table.add_row("NS Records", ", ".join(dns.get("NS", [])) or "-")

    em_sec = data.get("email_security", {})
    table.add_row("Email Security (SPF/DMARC)", f"Grade {em_sec.get('grade', '-')} ({em_sec.get('score', 0)}/100)")

    rdap = data.get("rdap", {})
    if rdap and not rdap.get("error"):
        table.add_row("Registrar (RDAP)", str(rdap.get("registrar", "-")))
        table.add_row("Registered / Expires", f"{rdap.get('created') or '-'} -> {rdap.get('expires') or '-'}")

    wb = data.get("wayback", {})
    if wb.get("archived"):
        table.add_row("Wayback Machine", f"Archived ({wb.get('timestamp')})")

    ssl_info = data.get("ssl", {})
    if ssl_info:
        table.add_row("SSL / TLS", f"{ssl_info.get('issuer', '-')} | {ssl_info.get('tls_version', '-')} (Exp: {ssl_info.get('not_after', '-')})")

    http_info = data.get("http", {})
    if http_info:
        table.add_row("HTTP Status & Title", f"[{http_info.get('status_code')}] {http_info.get('title', '-')}")
        table.add_row("Technologies", ", ".join(http_info.get("technologies", [])) or "-")
        table.add_row("Missing Security Headers", ", ".join(http_info.get("security_headers_missing", [])) or "None")

    subdomains = data.get("subdomains", [])
    table.add_row("Discovered Subdomains", str(len(subdomains)))
    console.print(table)

    if subdomains:
        sub_table = Table(title="Subdomains Sample (max 30)")
        sub_table.add_column("Subdomain", style="green")
        for sub in subdomains[:30]:
            sub_table.add_row(sub)
        console.print(sub_table)

    if data.get("warning"):
        console.print(f"[bold yellow]Warning:[/bold yellow] {data['warning']}")


def render_ip_results(console: Console, target: str, data: dict[str, Any]) -> None:
    """Render IP and network reconnaissance results."""
    if not data.get("valid"):
        console.print(f"[bold red]Error:[/bold red] {data.get('warning', 'Invalid IP.')}")
        return

    geo = data.get("geo", {})
    table = Table(title=f"Network Intelligence for {data.get('ip')}")
    table.add_column("Field", style="bold cyan")
    table.add_column("Value", style="white")
    table.add_row("Version / Scope", f"{data.get('version')} (Private: {data.get('is_private')})")
    table.add_row("Reverse DNS", str(data.get("reverse_dns", "-")))
    table.add_row("Location", f"{geo.get('country', '-')} / {geo.get('city', '-')}")
    table.add_row("ISP / ASN", f"{geo.get('isp', '-')} ({geo.get('asn', '-')})")
    table.add_row("Proxy / Hosting", f"Proxy: {geo.get('is_proxy_or_vpn')} | Hosting: {geo.get('is_hosting_or_dc')}")
    console.print(table)

    ports = data.get("open_ports", [])
    if ports:
        ptable = Table(title="Open Ports")
        ptable.add_column("Port", style="bold red")
        ptable.add_column("Service", style="cyan")
        ptable.add_column("Banner", style="dim")
        for p in ports:
            ptable.add_row(str(p["port"]), str(p["service"]), str(p.get("banner") or "-"))
        console.print(ptable)


def render_image_results(console: Console, data: dict[str, Any]) -> None:
    """Render file hashes and EXIF/GPS metadata."""
    if not data.get("exists"):
        console.print(f"[bold red]Error:[/bold red] {data.get('warning', 'File not found.')}")
        return

    hashes = data.get("hashes", {})
    table = Table(title=f"Metadata & Hashes for '{data.get('filename')}'")
    table.add_column("Key", style="bold cyan")
    table.add_column("Value", style="white")
    table.add_row("Size", f"{data.get('size_bytes', 0)} bytes")
    table.add_row("Dimensions / Format", f"{data.get('dimensions', '-')} ({data.get('format', '-')})")
    table.add_row("MD5", str(hashes.get("md5", "-")))
    table.add_row("SHA256", str(hashes.get("sha256", "-")))
    gps = data.get("gps", {})
    if gps:
        table.add_row("GPS Coordinates", f"{gps.get('latitude')}, {gps.get('longitude')} -> {gps.get('maps_url')}")
    console.print(table)

    tags = data.get("tags", {})
    if tags:
        ttable = Table(title="EXIF Tags (max 20)")
        ttable.add_column("Tag", style="magenta")
        ttable.add_column("Value", style="white")
        for k, v in list(tags.items())[:20]:
            ttable.add_row(str(k), str(v))
        console.print(ttable)


def render_dorks_results(console: Console, data: dict[str, Any]) -> None:
    """Render OSINT dorks table."""
    table = Table(title=f"OSINT Dorks for '{data.get('target')}' (type: {data.get('detected_type')})")
    table.add_column("Engine", style="bold magenta")
    table.add_column("Category", style="cyan")
    table.add_column("Query", style="green")
    table.add_column("URL", style="dim")
    for d in data.get("dorks", []):
        table.add_row(d["engine"], d["label"], d["query"], d["url"])
    console.print(table)


def render_correlation_results(console: Console, correlation: dict[str, Any]) -> None:
    """Render entity correlation graph summary and findings."""
    if not correlation:
        return
    stats = correlation.get("stats", {})
    tree = Tree(
        f"[bold magenta]Sokho Intelligence Graph[/bold magenta] "
        f"(Exposure: [bold red]{stats.get('exposure_score', 0)}/100[/bold red] | "
        f"Nodes: {stats.get('node_count', 0)} | Edges: {stats.get('edge_count', 0)})"
    )
    for f in correlation.get("findings", []):
        sev = f.get("severity", "info").upper()
        color = "red" if sev == "HIGH" else "yellow" if sev == "MEDIUM" else "cyan"
        tree.add(f"[{color}][{sev}][/{color}] {f.get('title')} — [dim]{f.get('detail')}[/dim]")
    console.print(tree)
