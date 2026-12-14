"""SOKHO Finder command line interface."""
from __future__ import annotations

import subprocess
import sys
import webbrowser
from pathlib import Path
from typing import Annotated, List, Optional

import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from sokho_finder import __version__
from sokho_finder.core import reporter
from sokho_finder.core import tools as tools_registry
from sokho_finder.core.engine import Engine
from sokho_finder.core.module_manager import get_modules_status, set_module_enabled
from sokho_finder.core.scan import KINDS, detect_kind, run_scan
from sokho_finder.database.history import get_history, save_result_scan
from sokho_finder.models import (
    BLOCKED,
    ERROR,
    FOUND,
    INFO,
    NOT_FOUND,
    STATUS_LABELS,
    UNKNOWN,
)

app = typer.Typer(
    name="sokho",
    help="SOKHO Finder - modular OSINT toolkit (username, email, domain, IP, phone, files).",
    no_args_is_help=True,
    rich_markup_mode="rich",
)

username_app = typer.Typer(help="Username reconnaissance (native + Sherlock/Maigret).")
modules_app = typer.Typer(help="Enable or disable modules.")

app.add_typer(username_app, name="username")
app.add_typer(modules_app, name="modules")

console = Console()

BANNER = r"""
  ____   ___  _  _ _  _  ___
 / __|  / _ \| || | || |/ _ \
 \__ \ | (_) | __ | || | (_) |
 |___/  \___/|_||_|\__/ \___/

  S O K H O   F I N D E R
"""

# ---------------------------------------------------------------------------
# Reusable option types
# ---------------------------------------------------------------------------
TimeoutOpt = Annotated[
    float,
    typer.Option("--timeout", "-t", help="Per-request timeout in seconds.", min=1.0, max=120.0),
]
WorkersOpt = Annotated[
    int,
    typer.Option("--workers", "-w", help="Concurrent workers.", min=1, max=128),
]
QuietOpt = Annotated[bool, typer.Option("--quiet", "-q", help="Only print found results.")]
VerboseOpt = Annotated[
    bool, typer.Option("--verbose", "-v", help="Show every check, including misses.")
]
ExternalOpt = Annotated[
    str,
    typer.Option(
        "--external",
        "-x",
        help="Comma separated external tools (sherlock,maigret,holehe,theharvester,subfinder,phoneinfoga,exiftool) or 'all'.",
    ),
]
JsonOpt = Annotated[Optional[Path], typer.Option("--json", help="Custom JSON report path.")]
HtmlOpt = Annotated[Optional[Path], typer.Option("--html", help="Custom HTML report path.")]
NoReportOpt = Annotated[
    bool, typer.Option("--no-report", help="Do not write JSON/HTML reports.")
]
OpenOpt = Annotated[
    bool, typer.Option("--open", help="Open the HTML report in the default browser.")
]
DorksOpt = Annotated[
    bool, typer.Option("--dorks", help="Append ready-made search dorks to the scan.")
]

STATUS_COLORS = {
    FOUND: "green",
    INFO: "blue",
    BLOCKED: "yellow",
    UNKNOWN: "dim",
    NOT_FOUND: "dim",
    ERROR: "red",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _split(value: Optional[str]) -> List[str]:
    return [part.strip() for part in (value or "").split(",") if part.strip()]


def _engine(timeout: float, workers: int, quiet: bool, verbose: bool) -> Engine:
    return Engine(
        timeout=timeout,
        workers=workers,
        quiet=quiet,
        verbose=verbose,
        console=console,
    )


def _resolve_external(value: str, kind: str) -> List[str]:
    names = _split(value)
    if not names:
        return []
    if any(name.lower() == "all" for name in names):
        return [
            name
            for name, tool in tools_registry.TOOLS.items()
            if kind in tool.targets
        ]

    resolved: List[str] = []
    for name in names:
        tool = tools_registry.get(name)
        if tool is None:
            console.print(
                f"[yellow]Unknown tool '{escape(name)}' - run `sokho tools`.[/yellow]"
            )
            continue
        resolved.append(tool.name)
    return resolved


def _show_summary(result, verbose: bool = False) -> None:
    counts = result.counts
    console.print()
    console.print(
        f"[bold]Summary[/bold]  "
        f"[green]{counts[FOUND]} found[/green] | "
        f"[blue]{counts[INFO]} info[/blue] | "
        f"[yellow]{counts[BLOCKED]} blocked[/yellow] | "
        f"[dim]{counts[NOT_FOUND]} not found[/dim] | "
        f"[red]{counts[ERROR]} error[/red]  "
        f"[dim]({result.duration:.1f}s)[/dim]"
    )

    rows = (
        result.findings
        if verbose
        else [finding for finding in result.findings if finding.status in (FOUND, INFO)]
    )
    if not rows:
        # Surface failures even in quiet mode: otherwise a broken external
        # tool looks like a silent no-result scan.
        rows = [finding for finding in result.findings if finding.status == ERROR]
    if not rows:
        console.print("[yellow]No results.[/yellow]")
        return

    table = Table(
        show_header=True,
        header_style="bold magenta",
        box=None,
        pad_edge=False,
        expand=True,
    )
    table.add_column("Status", width=10)
    table.add_column("Platform", style="cyan", no_wrap=True)
    table.add_column("Detail", overflow="fold")
    table.add_column("Link", overflow="fold")

    for finding in rows[:400]:
        color = STATUS_COLORS.get(finding.status, "white")
        table.add_row(
            f"[{color}]{STATUS_LABELS.get(finding.status, finding.status)}[/{color}]",
            escape(finding.platform),
            escape((finding.detail or "")[:220]),
            escape(finding.url),
        )

    console.print(table)
    if len(rows) > 400:
        console.print(f"[dim]... {len(rows) - 400} more row(s) in the report.[/dim]")


def _finish(
    engine: Engine,
    kind: str,
    target: str,
    json_path: Optional[Path] = None,
    html_path: Optional[Path] = None,
    no_report: bool = False,
    open_report: bool = False,
    verbose: bool = False,
):
    result = engine.finish(
        kind, target, meta={"interface": "cli", "version": __version__}
    )
    _show_summary(result, verbose=verbose)

    paths = reporter.save_result(
        result,
        json_path=json_path,
        html_path=html_path,
        no_report=no_report,
    )
    try:
        save_result_scan(result)
    except Exception as exc:  # history must never break a scan
        console.print(f"[dim]history not saved: {escape(str(exc))}[/dim]")

    if paths.get("json"):
        console.print(f"[dim]JSON  -> {escape(paths['json'])}[/dim]")
    if paths.get("html"):
        console.print(f"[dim]HTML  -> {escape(paths['html'])}[/dim]")
        if open_report:
            webbrowser.open(Path(paths["html"]).resolve().as_uri())
    return result


# ---------------------------------------------------------------------------
# General commands
# ---------------------------------------------------------------------------
@app.callback(invoke_without_command=True)
def main(
    show_version: Annotated[
        bool,
        typer.Option("--version", "-V", help="Show version and exit.", is_eager=True),
    ] = False,
) -> None:
    """SOKHO Finder - OSINT intelligence toolkit."""

    if show_version:
        console.print(f"[bold magenta]SOKHO Finder[/bold magenta] v{__version__}")
        raise typer.Exit()


@app.command()
def dashboard() -> None:
    """Show the SOKHO Finder dashboard."""

    console.print(
        Panel(
            f"[bold magenta]{BANNER}[/bold magenta]\n"
            f"[dim]v{__version__} | modular OSINT toolkit[/dim]",
            title="[bold magenta]SOKHO FINDER[/bold magenta]",
            border_style="bright_magenta",
        )
    )

    modules = get_modules_status()
    enabled = sum(1 for value in modules.values() if value)
    installed = sum(1 for path in tools_registry.availability().values() if path)

    table = Table(box=None, pad_edge=False, show_header=False)
    table.add_column("key", style="dim", width=18)
    table.add_column("value")
    table.add_row("native engine", f"[green]ready[/green] | {len(_native_sites())} sites")
    table.add_row("modules", f"[green]{enabled}[/green]/{len(modules)} enabled")
    table.add_row("external tools", f"[green]{installed}[/green]/{len(tools_registry.TOOLS)} installed")
    table.add_row("reports", "[cyan]reports/[/cyan]")
    table.add_row("history", "[cyan]database/sokho_history.db[/cyan]")
    console.print(table)

    console.print("\n[bold]Quick start[/bold]")
    console.print("  [cyan]sokho username scan torvalds -x sherlock[/cyan]")
    console.print("  [cyan]sokho email someone@example.com -x holehe[/cyan]")
    console.print("  [cyan]sokho domain example.com[/cyan]")
    console.print("  [cyan]sokho serve[/cyan]  [dim]| web dashboard[/dim]")


def _native_sites() -> List[dict]:
    from sokho_finder.modules.username import load_sites

    return load_sites()


@app.command()
def version() -> None:
    """Show application version."""

    console.print(f"[bold magenta]SOKHO Finder[/bold magenta] v{__version__}")


@app.command()
def history(
    limit: Annotated[int, typer.Option("--limit", "-n", min=1, max=500)] = 20,
) -> None:
    """Display recent scan history."""

    records = get_history(limit=limit)

    table = Table(title="SOKHO FINDER | SCAN HISTORY")
    table.add_column("ID", style="cyan")
    table.add_column("Kind")
    table.add_column("Target")
    table.add_column("Created At")
    table.add_column("Modules")
    table.add_column("Found")

    for record in records:
        tools = record.get("results", [])
        modules = ", ".join(
            str(item.get("tool", "unknown")) for item in tools if isinstance(item, dict)
        )
        found = sum(
            int(item.get("found", 0))
            for item in tools
            if isinstance(item, dict)
        )
        table.add_row(
            str(record.get("id", "")),
            str(record.get("kind", "")),
            str(record.get("target", "")),
            str(record.get("created_at", "")),
            modules,
            str(found),
        )

    console.print(table)


@app.command()
def report(
    target: str,
    kind: Annotated[str, typer.Option("--kind", "-k", help="username|email|domain|ip|phone|file")] = "username",
) -> None:
    """Show JSON/HTML report locations for a target."""

    safe = reporter.sanitize(target)
    base = Path("reports") / safe if kind == "username" else Path("reports") / kind / safe
    json_file = base / f"{safe}_report.json"
    html_file = base / f"{safe}_report.html"

    table = Table(title=f"REPORTS | {target}")
    table.add_column("Report")
    table.add_column("Status")
    table.add_column("Path")

    table.add_row(
        "JSON",
        "[green]available[/green]" if json_file.exists() else "[red]missing[/red]",
        str(json_file),
    )
    table.add_row(
        "HTML",
        "[green]available[/green]" if html_file.exists() else "[red]missing[/red]",
        str(html_file),
    )
    console.print(table)

    if not json_file.exists() and not html_file.exists():
        console.print("[yellow]No reports found for this target.[/yellow]")


# ---------------------------------------------------------------------------
# Username
# ---------------------------------------------------------------------------
@username_app.command("scan")
def username_scan(
    username: str,
    category: Annotated[
        Optional[List[str]],
        typer.Option("--category", "-c", help="Filter by site category (repeatable)."),
    ] = None,
    only: Annotated[
        Optional[str], typer.Option("--only", help="Comma separated site names.")
    ] = None,
    exclude: Annotated[
        Optional[str], typer.Option("--exclude", help="Comma separated site names.")
    ] = None,
    all_sites: Annotated[
        bool,
        typer.Option("--all-sites", help="Include sites with anti-bot protection."),
    ] = False,
    external: ExternalOpt = "",
    timeout: TimeoutOpt = 10.0,
    workers: WorkersOpt = 24,
    quiet: QuietOpt = False,
    verbose: VerboseOpt = False,
    json_path: JsonOpt = None,
    html_path: HtmlOpt = None,
    no_report: NoReportOpt = False,
    open_report: OpenOpt = False,
) -> None:
    """Probe 50+ sites natively, optionally with Sherlock/Maigret.

    Examples:

      sokho username scan torvalds
      sokho username scan torvalds -x sherlock,maigret
      sokho username scan torvalds --only GitHub,GitLab --verbose
    """

    from sokho_finder.modules import external as external_module
    from sokho_finder.modules import username as username_module

    engine = _engine(timeout, workers, quiet, verbose)
    console.print(
        f"[bold magenta]SOKHO[/bold magenta] | username scan | [cyan]{escape(username)}[/cyan]"
    )

    username_module.scan_username(
        username,
        engine,
        categories=category,
        only=_split(only),
        exclude=_split(exclude),
        include_unreliable=all_sites,
    )
    for tool in _resolve_external(external, "username"):
        external_module.run_external(tool, "username", username, engine)

    _finish(
        engine,
        "username",
        username,
        json_path,
        html_path,
        no_report,
        open_report,
        verbose,
    )


@username_app.command("sherlock")
def username_sherlock(
    username: str,
    timeout: TimeoutOpt = 10.0,
    workers: WorkersOpt = 24,
    quiet: QuietOpt = False,
    verbose: VerboseOpt = False,
    json_path: JsonOpt = None,
    html_path: HtmlOpt = None,
    no_report: NoReportOpt = False,
    open_report: OpenOpt = False,
) -> None:
    """Search a username with Sherlock only (legacy command)."""

    from sokho_finder.modules import external as external_module

    engine = _engine(timeout, workers, quiet, verbose)
    console.print(
        f"[bold magenta]SOKHO[/bold magenta] | sherlock | [cyan]{escape(username)}[/cyan]"
    )
    external_module.run_external("sherlock", "username", username, engine)
    _finish(
        engine,
        "username",
        username,
        json_path,
        html_path,
        no_report,
        open_report,
        verbose,
    )


@username_app.command("maigret")
def username_maigret(
    username: str,
    timeout: TimeoutOpt = 10.0,
    workers: WorkersOpt = 24,
    quiet: QuietOpt = False,
    verbose: VerboseOpt = False,
    json_path: JsonOpt = None,
    html_path: HtmlOpt = None,
    no_report: NoReportOpt = False,
    open_report: OpenOpt = False,
) -> None:
    """Search a username with Maigret only (legacy command)."""

    from sokho_finder.modules import external as external_module

    engine = _engine(timeout, workers, quiet, verbose)
    console.print(
        f"[bold magenta]SOKHO[/bold magenta] | maigret | [cyan]{escape(username)}[/cyan]"
    )
    external_module.run_external("maigret", "username", username, engine)
    _finish(
        engine,
        "username",
        username,
        json_path,
        html_path,
        no_report,
        open_report,
        verbose,
    )


@username_app.command("both")
def username_both(
    username: str,
    timeout: TimeoutOpt = 10.0,
    workers: WorkersOpt = 24,
    quiet: QuietOpt = False,
    verbose: VerboseOpt = False,
    json_path: JsonOpt = None,
    html_path: HtmlOpt = None,
    no_report: NoReportOpt = False,
    open_report: OpenOpt = False,
) -> None:
    """Run Sherlock and Maigret for the same username (legacy command)."""

    from sokho_finder.modules import external as external_module

    engine = _engine(timeout, workers, quiet, verbose)
    console.print(
        f"[bold magenta]SOKHO[/bold magenta] | sherlock + maigret | [cyan]{escape(username)}[/cyan]"
    )
    external_module.run_external("sherlock", "username", username, engine)
    external_module.run_external("maigret", "username", username, engine)
    _finish(
        engine,
        "username",
        username,
        json_path,
        html_path,
        no_report,
        open_report,
        verbose,
    )


# ---------------------------------------------------------------------------
# Other target kinds
# ---------------------------------------------------------------------------
@app.command("email")
def email_command(
    address: str,
    external: ExternalOpt = "",
    timeout: TimeoutOpt = 10.0,
    workers: WorkersOpt = 24,
    quiet: QuietOpt = False,
    verbose: VerboseOpt = False,
    json_path: JsonOpt = None,
    html_path: HtmlOpt = None,
    no_report: NoReportOpt = False,
    open_report: OpenOpt = False,
) -> None:
    """Email OSINT: Gravatar, Keybase, EmailRep, DNS and optional holehe."""

    engine = _engine(timeout, workers, quiet, verbose)
    console.print(
        f"[bold magenta]SOKHO[/bold magenta] | email | [cyan]{escape(address)}[/cyan]"
    )
    run_scan(
        address,
        "email",
        engine,
        external=_resolve_external(external, "email"),
    )
    _finish(
        engine,
        "email",
        address,
        json_path,
        html_path,
        no_report,
        open_report,
        verbose,
    )


@app.command("domain")
def domain_command(
    domain: str,
    subdomains: Annotated[
        bool, typer.Option("--subdomains/--no-subdomains", help="Query crt.sh for subdomains.")
    ] = True,
    external: ExternalOpt = "",
    timeout: TimeoutOpt = 10.0,
    workers: WorkersOpt = 24,
    quiet: QuietOpt = False,
    verbose: VerboseOpt = False,
    json_path: JsonOpt = None,
    html_path: HtmlOpt = None,
    no_report: NoReportOpt = False,
    open_report: OpenOpt = False,
) -> None:
    """Domain OSINT: DNS, RDAP/WHOIS, HTTP fingerprint, CT subdomains."""

    engine = _engine(timeout, workers, quiet, verbose)
    console.print(
        f"[bold magenta]SOKHO[/bold magenta] | domain | [cyan]{escape(domain)}[/cyan]"
    )
    run_scan(
        domain,
        "domain",
        engine,
        external=_resolve_external(external, "domain"),
        subdomains=subdomains,
    )
    _finish(
        engine,
        "domain",
        domain,
        json_path,
        html_path,
        no_report,
        open_report,
        verbose,
    )


@app.command("ip")
def ip_command(
    address: str,
    timeout: TimeoutOpt = 10.0,
    workers: WorkersOpt = 24,
    quiet: QuietOpt = False,
    verbose: VerboseOpt = False,
    json_path: JsonOpt = None,
    html_path: HtmlOpt = None,
    no_report: NoReportOpt = False,
    open_report: OpenOpt = False,
) -> None:
    """IP OSINT: geolocation, ASN/org, RDAP and reverse DNS."""

    engine = _engine(timeout, workers, quiet, verbose)
    console.print(
        f"[bold magenta]SOKHO[/bold magenta] | ip | [cyan]{escape(address)}[/cyan]"
    )
    run_scan(address, "ip", engine)
    _finish(
        engine,
        "ip",
        address,
        json_path,
        html_path,
        no_report,
        open_report,
        verbose,
    )


@app.command("phone")
def phone_command(
    number: str,
    external: ExternalOpt = "",
    timeout: TimeoutOpt = 10.0,
    workers: WorkersOpt = 24,
    quiet: QuietOpt = False,
    verbose: VerboseOpt = False,
    json_path: JsonOpt = None,
    html_path: HtmlOpt = None,
    no_report: NoReportOpt = False,
    open_report: OpenOpt = False,
) -> None:
    """Phone OSINT: E.164 normalization, country, carrier links, phoneinfoga."""

    engine = _engine(timeout, workers, quiet, verbose)
    console.print(
        f"[bold magenta]SOKHO[/bold magenta] | phone | [cyan]{escape(number)}[/cyan]"
    )
    run_scan(number, "phone", engine, external=_resolve_external(external, "phone"))
    _finish(
        engine,
        "phone",
        number,
        json_path,
        html_path,
        no_report,
        open_report,
        verbose,
    )


@app.command("file")
def file_command(
    path: str,
    external: Annotated[
        str, typer.Option("--external", "-x", help="Comma separated tools (exiftool) or 'all'.")
    ] = "exiftool",
    timeout: TimeoutOpt = 10.0,
    workers: WorkersOpt = 24,
    quiet: QuietOpt = False,
    verbose: VerboseOpt = False,
    json_path: JsonOpt = None,
    html_path: HtmlOpt = None,
    no_report: NoReportOpt = False,
    open_report: OpenOpt = False,
) -> None:
    """Local file OSINT: hashes, real type, entropy and EXIF via exiftool."""

    engine = _engine(timeout, workers, quiet, verbose)
    console.print(
        f"[bold magenta]SOKHO[/bold magenta] | file | [cyan]{escape(path)}[/cyan]"
    )
    run_scan(path, "file", engine, external=_resolve_external(external, "file"))
    _finish(
        engine,
        "file",
        path,
        json_path,
        html_path,
        no_report,
        open_report,
        verbose,
    )


@app.command("dorks")
def dorks_command(target: str) -> None:
    """Print ready-made search dorks for a target."""

    from sokho_finder.modules import dorks as dorks_module

    engine = Engine(quiet=True)
    dorks_module.add_dorks(target, engine)
    result = engine.finish("dorks", target)

    table = Table(title=f"DORKS | {target}", box=None, pad_edge=False, expand=True)
    table.add_column("Search", style="cyan", no_wrap=True)
    table.add_column("URL", overflow="fold")
    for finding in result.findings:
        if finding.url:
            table.add_row(escape(finding.platform), escape(finding.url))
    console.print(table)


@app.command("scan")
def scan_command(
    target: str,
    kind: Annotated[
        str,
        typer.Option("--kind", "-k", help="username|email|domain|ip|phone|file|auto"),
    ] = "auto",
    external: ExternalOpt = "",
    dorks: DorksOpt = False,
    subdomains: Annotated[
        bool, typer.Option("--subdomains/--no-subdomains", help="Query crt.sh for subdomains.")
    ] = True,
    timeout: TimeoutOpt = 10.0,
    workers: WorkersOpt = 24,
    quiet: QuietOpt = False,
    verbose: VerboseOpt = False,
    json_path: JsonOpt = None,
    html_path: HtmlOpt = None,
    no_report: NoReportOpt = False,
    open_report: OpenOpt = False,
) -> None:
    """Auto-detect the target type and run every relevant check."""

    chosen = detect_kind(target) if kind in ("", "auto") else kind.lower()
    if chosen not in KINDS:
        console.print(f"[red]Unknown kind '{escape(kind)}'. Choose from: {', '.join(KINDS)}[/red]")
        raise typer.Exit(code=2)

    engine = _engine(timeout, workers, quiet, verbose)
    console.print(
        f"[bold magenta]SOKHO[/bold magenta] | full scan | [cyan]{escape(target)}[/cyan] "
        f"[dim](kind: {chosen})[/dim]"
    )
    run_scan(
        target,
        chosen,
        engine,
        external=_resolve_external(external, chosen),
        subdomains=subdomains,
        with_dorks=dorks,
    )
    _finish(
        engine,
        chosen,
        target,
        json_path,
        html_path,
        no_report,
        open_report,
        verbose,
    )


# ---------------------------------------------------------------------------
# Modules
# ---------------------------------------------------------------------------
@modules_app.command("status")
def modules_status() -> None:
    """Display the status of all modules."""

    modules = get_modules_status()
    table = Table(title="SOKHO FINDER | MODULES")
    table.add_column("Module", style="cyan")
    table.add_column("Status")

    for name, enabled in modules.items():
        status = "[green]ENABLED[/green]" if enabled else "[red]DISABLED[/red]"
        table.add_row(name, status)

    console.print(table)


@modules_app.command("enable")
def modules_enable(name: str) -> None:
    """Enable a module."""

    try:
        set_module_enabled(name, True)
        console.print(f"[green]Module '{escape(name)}' enabled.[/green]")
    except (ValueError, RuntimeError) as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(code=1)


@modules_app.command("disable")
def modules_disable(name: str) -> None:
    """Disable a module."""

    try:
        set_module_enabled(name, False)
        console.print(f"[yellow]Module '{escape(name)}' disabled.[/yellow]")
    except (ValueError, RuntimeError) as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(code=1)


# ---------------------------------------------------------------------------
# External tools
# ---------------------------------------------------------------------------
@app.command("tools")
def tools_command() -> None:
    """List external OSINT tools and whether they are installed."""

    table = Table(title="SOKHO FINDER | EXTERNAL TOOLS")
    table.add_column("Tool", style="cyan", no_wrap=True)
    table.add_column("Targets", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Install", overflow="fold")

    for name, tool in tools_registry.TOOLS.items():
        path = tools_registry.resolve(name)
        status = "[green]installed[/green]" if path else "[red]missing[/red]"
        table.add_row(
            escape(tool.name),
            ", ".join(tool.targets),
            status,
            escape(tool.install_command or "-"),
        )

    console.print(table)


@app.command("install")
def install_command(
    names: Annotated[List[str], typer.Argument(help="Tool name(s) to install.")],
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Do not ask for confirmation.")] = False,
) -> None:
    """Install external tools (pip tools are installed automatically)."""

    for name in names:
        tool = tools_registry.get(name)
        if tool is None:
            console.print(f"[red]Unknown tool '{escape(name)}'.[/red]")
            continue

        if tools_registry.resolve(tool.name):
            console.print(f"[green]{escape(tool.name)} is already installed.[/green]")
            continue

        if tool.kind == "pip" and tool.package:
            command = [sys.executable, "-m", "pip", "install", "--upgrade", tool.package]
            console.print(f"[cyan]{' '.join(command)}[/cyan]")
            if not yes and not typer.confirm(f"Install {tool.name}?", default=True):
                continue
            completed = subprocess.run(command, check=False)
            if completed.returncode == 0:
                console.print(f"[green]{escape(tool.name)} installed.[/green]")
            else:
                console.print(f"[red]pip exited with code {completed.returncode}.[/red]")
        else:
            console.print(
                f"[yellow]{escape(tool.name)} is not a pip package. Run:[/yellow]\n"
                f"  [cyan]{escape(tool.install_command)}[/cyan]"
            )


# ---------------------------------------------------------------------------
# Web dashboard
# ---------------------------------------------------------------------------
@app.command("serve")
def serve_command(
    host: Annotated[str, typer.Option("--host", help="Bind address.")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", "-p", min=1, max=65535)] = 8765,
    timeout: TimeoutOpt = 10.0,
    workers: WorkersOpt = 24,
) -> None:
    """Start the local web dashboard."""

    from sokho_finder.web import serve

    serve(host=host, port=port, timeout=timeout, workers=workers)


if __name__ == "__main__":
    app()
