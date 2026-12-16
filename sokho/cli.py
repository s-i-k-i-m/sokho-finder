"""Unified CLI entry point for Sokho Finder v2.0."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt

from sokho.reporter import (
    build_report,
    export_report,
    render_correlation_results,
    render_domain_results,
    render_dorks_results,
    render_email_results,
    render_image_results,
    render_ip_results,
    render_phone_results,
    render_username_results,
)
from sokho.runners import (
    generate_dorks,
    run_combined_scan,
    run_domain_recon,
    run_email_osint,
    run_image_metadata,
    run_ip_recon,
    run_phone_osint,
    run_sherlock,
)

app = typer.Typer(
    name="sokho",
    help="Sokho Finder v2.0 — Unified OSINT platform, entity correlation, and interactive dossiers.",
    no_args_is_help=True,
)
console = Console()


def _print_header(mode: str, target: str, output: Optional[Path]) -> None:
    details = f"[bold cyan]Module:[/bold cyan] {mode}\n[bold cyan]Target:[/bold cyan] {target}"
    if output:
        details += f"\n[bold cyan]Output:[/bold cyan] {output}"
    console.print(Panel(details, title="Sokho Finder v2.0", border_style="bright_magenta"))


def _save_if_requested(
    mode: str, target: str, data: dict, output: Optional[Path], fmt: str
) -> None:
    if not output:
        return
    report = build_report(mode=mode, target=target, results=data)
    saved_files = export_report(report, output, fmt=fmt)
    for path in saved_files:
        console.print(f"[bold green]✔[/bold green] Report saved to [bold]{path}[/bold].")


@app.command()
def username(
    target: str = typer.Argument(..., help="Target username (e.g. octocat)"),
    sites: Optional[str] = typer.Option(None, "--sites", "-s", help="Comma-separated list of sites"),
    proxy: Optional[str] = typer.Option(None, "--proxy", "-p", help="Proxy URL (e.g. socks5://127.0.0.1:9050)"),
    timeout: int = typer.Option(10, "--timeout", "-t", min=1, max=120, help="Request timeout in seconds"),
    enrich: bool = typer.Option(True, "--enrich/--no-enrich", help="Enrich profiles with metadata & leads"),
    fmt: str = typer.Option("json", "--format", "-f", help="Export format: json | md | html | all"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output file path"),
) -> None:
    """Search a username via Sherlock and enrich profile metadata."""
    _print_header("Username OSINT", target, output)
    with console.status(f"[bold cyan]Investigating '{target}' across platforms...[/bold cyan]"):
        result = run_sherlock(target=target, sites=sites, proxy=proxy, timeout=timeout, enrich=enrich)
    render_username_results(console, target, result)
    _save_if_requested("username", target, result, output, fmt)


@app.command()
def email(
    target: str = typer.Argument(..., help="Target email address (e.g. user@example.com)"),
    breach: bool = typer.Option(False, "--breach", "-b", help="Check breaches via HIBP / h8mail"),
    fmt: str = typer.Option("json", "--format", "-f", help="Export format: json | md | html | all"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output file path"),
) -> None:
    """Analyze email syntax, MX/SPF/DMARC, Gravatar, GitHub, and breaches."""
    _print_header("Email OSINT", target, output)
    with console.status(f"[bold cyan]Analyzing email {target}...[/bold cyan]"):
        result = run_email_osint(target, check_breach=breach)
    render_email_results(console, target, result)
    _save_if_requested("email", target, result, output, fmt)


@app.command()
def phone(
    number: str = typer.Argument(..., help="Phone number with country code (e.g. +14155552671)"),
    scan_social: bool = typer.Option(False, "--social", help="Check platform registrations (Ignorant)"),
    fmt: str = typer.Option("json", "--format", "-f", help="Export format: json | md | html | all"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output file path"),
) -> None:
    """Analyze phone telecom metadata and generate messaging lookup links."""
    _print_header("Phone OSINT", number, output)
    with console.status(f"[bold cyan]Analyzing phone {number}...[/bold cyan]"):
        result = run_phone_osint(number=number, scan_social=scan_social)
    render_phone_results(console, number, result)
    _save_if_requested("phone", number, result, output, fmt)


@app.command()
def domain(
    target: str = typer.Argument(..., help="Target domain name (e.g. example.com)"),
    passive_only: bool = typer.Option(True, "--passive/--active", help="Passive recon vs active SSL/HTTP inspection"),
    fmt: str = typer.Option("json", "--format", "-f", help="Export format: json | md | html | all"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output file path"),
) -> None:
    """Recon domain via DoH DNS, email security audit, RDAP, crt.sh, Wayback, and SSL/HTTP."""
    _print_header("Domain Recon", target, output)
    with console.status(f"[bold cyan]Running reconnaissance on {target}...[/bold cyan]"):
        result = run_domain_recon(target=target, passive_only=passive_only)
    render_domain_results(console, target, result)
    _save_if_requested("domain", target, result, output, fmt)


@app.command()
def ip(
    target: str = typer.Argument(..., help="Target IP address or hostname (e.g. 1.1.1.1)"),
    ports: bool = typer.Option(False, "--ports", help="Probe common TCP ports and read banners"),
    fmt: str = typer.Option("json", "--format", "-f", help="Export format: json | md | html | all"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output file path"),
) -> None:
    """Inspect IP geolocation, ASN, RDAP, reverse DNS, and optional open ports."""
    _print_header("IP & Network Recon", target, output)
    with console.status(f"[bold cyan]Inspecting IP {target}...[/bold cyan]"):
        result = run_ip_recon(target=target, scan_ports=ports)
    render_ip_results(console, target, result)
    _save_if_requested("ip", target, result, output, fmt)


@app.command()
def meta(
    file_path: Path = typer.Argument(..., help="Path to local image or file for metadata extraction"),
    fmt: str = typer.Option("json", "--format", "-f", help="Export format: json | md | html | all"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output file path"),
) -> None:
    """Extract file hashes, EXIF tags, and GPS coordinates from an image/file."""
    _print_header("Metadata & EXIF Recon", str(file_path), output)
    with console.status("[bold cyan]Extracting metadata...[/bold cyan]"):
        result = run_image_metadata(file_path)
    render_image_results(console, result)
    _save_if_requested("meta", str(file_path), result, output, fmt)


@app.command()
def dorks(
    target: str = typer.Argument(..., help="Target (domain, email, username, phone, or IP)"),
    target_type: str = typer.Option("auto", "--type", "-t", help="Target type: auto|domain|email|username|phone|ip"),
    fmt: str = typer.Option("json", "--format", "-f", help="Export format: json | md | html | all"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output file path"),
) -> None:
    """Generate targeted Google, GitHub, Shodan, and Censys OSINT dorks."""
    _print_header("OSINT Dork Generator", target, output)
    result = generate_dorks(target, target_type=target_type)
    render_dorks_results(console, result)
    _save_if_requested("dorks", target, result, output, fmt)


@app.command()
def scan(
    user: Optional[str] = typer.Option(None, "--user", "-u", help="Target username"),
    em: Optional[str] = typer.Option(None, "--email", "-e", help="Target email"),
    tel: Optional[str] = typer.Option(None, "--phone", help="Target phone number"),
    dom: Optional[str] = typer.Option(None, "--domain", "-d", help="Target domain"),
    ip_addr: Optional[str] = typer.Option(None, "--ip", help="Target IP address"),
    image_path: Optional[Path] = typer.Option(None, "--image", help="Local image file for EXIF analysis"),
    passive_only: bool = typer.Option(True, "--passive/--active", help="Passive recon vs active SSL/HTTP inspection"),
    ports: bool = typer.Option(False, "--ports", help="Probe common ports on IP target"),
    breach: bool = typer.Option(False, "--breach", help="Check email breaches"),
    auto_pivot: bool = typer.Option(True, "--auto-pivot/--no-auto-pivot", help="Follow newly discovered leads automatically"),
    fmt: str = typer.Option("all", "--format", "-f", help="Export format: json | md | html | all"),
    output: Path = typer.Option(Path("sokho_dossier"), "--output", "-o", help="Base output path for final dossier"),
) -> None:
    """Run a concurrent multi-vector scan with auto-pivoting and unified dossier export."""
    if not any([user, em, tel, dom, ip_addr, image_path]):
        console.print("[bold red]Error:[/bold red] Specify at least one target (--user, --email, --phone, --domain, --ip, or --image).")
        raise typer.Exit(code=1)

    summary = ", ".join(
        filter(
            None,
            [
                f"user={user}" if user else None,
                f"email={em}" if em else None,
                f"phone={tel}" if tel else None,
                f"domain={dom}" if dom else None,
                f"ip={ip_addr}" if ip_addr else None,
                f"image={image_path.name}" if image_path else None,
            ],
        )
    )
    _print_header("Full Multi-Vector Scan", summary, output)
    with console.status("[bold yellow]Running modules concurrently, auto-pivoting, and building correlation graph...[/bold yellow]"):
        results = run_combined_scan(
            user=user,
            email=em,
            tel=tel,
            dom=dom,
            ip=ip_addr,
            image_path=image_path,
            passive_only=passive_only,
            scan_ports=ports,
            check_breach=breach,
            auto_pivot=auto_pivot,
        )

    if "username" in results and user:
        render_username_results(console, user, results["username"])
    if "email" in results and em:
        render_email_results(console, em, results["email"])
    if "phone" in results and tel:
        render_phone_results(console, tel, results["phone"])
    if "domain" in results and dom:
        render_domain_results(console, dom, results["domain"])
    if "ip" in results and ip_addr:
        render_ip_results(console, ip_addr, results["ip"])
    if "image" in results:
        render_image_results(console, results["image"])
    if "correlation" in results:
        render_correlation_results(console, results["correlation"])

    _save_if_requested("combined", summary, results, output, fmt)


@app.command()
def interactive() -> None:
    """Guided interactive OSINT investigation wizard."""
    console.print(Panel("Welcome to [bold magenta]Sokho Finder v2.0[/bold magenta] Interactive Wizard.", border_style="cyan"))
    user = Prompt.ask("Username (optional)", default="").strip() or None
    em = Prompt.ask("Email (optional)", default="").strip() or None
    tel = Prompt.ask("Phone number with country code (optional)", default="").strip() or None
    dom = Prompt.ask("Domain (optional)", default="").strip() or None
    ip_addr = Prompt.ask("IP address (optional)", default="").strip() or None
    active = Confirm.ask("Run active HTTP/SSL inspection on domain?", default=False) if dom else False
    out_name = Prompt.ask("Output dossier base filename", default="sokho_dossier")

    if not any([user, em, tel, dom, ip_addr]):
        console.print("[yellow]No target provided. Exiting.[/yellow]")
        raise typer.Exit(code=0)

    scan(
        user=user,
        em=em,
        tel=tel,
        dom=dom,
        ip_addr=ip_addr,
        passive_only=not active,
        fmt="all",
        output=Path(out_name),
    )


if __name__ == "__main__":
    app()
