"""رابط خط فرمان (CLI) یکپارچه برای Sokho Finder v2.0."""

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
    help="Sokho Finder v2.0 — پلتفرم جامع OSINT، همبستگی اطلاعات و تولید پرونده تعاملی.",
    no_args_is_help=True,
)
console = Console()


def _print_header(mode: str, target: str, output: Optional[Path]) -> None:
    details = f"[bold cyan]ماژول:[/bold cyan] {mode}\n[bold cyan]هدف:[/bold cyan] {target}"
    if output:
        details += f"\n[bold cyan]خروجی:[/bold cyan] {output}"
    console.print(Panel(details, title="Sokho Finder v2.0", border_style="bright_magenta"))


def _save_if_requested(
    mode: str, target: str, data: dict, output: Optional[Path], fmt: str
) -> None:
    if not output:
        return
    report = build_report(mode=mode, target=target, results=data)
    saved_files = export_report(report, output, fmt=fmt)
    for path in saved_files:
        console.print(f"[bold green]✔[/bold green] گزارش در [bold]{path}[/bold] ذخیره شد.")


@app.command()
def username(
    target: str = typer.Argument(..., help="نام کاربری هدف (مثال: octocat)"),
    sites: Optional[str] = typer.Option(None, "--sites", "-s", help="لیست سایت‌های خاص با کاما"),
    proxy: Optional[str] = typer.Option(None, "--proxy", "-p", help="آدرس پروکسی (socks5://...)"),
    timeout: int = typer.Option(10, "--timeout", "-t", min=1, max=120, help="مهلت زمانی (ثانیه)"),
    enrich: bool = typer.Option(True, "--enrich/--no-enrich", help="استخراج متادیتای پروفایل‌ها و سرنخ‌ها"),
    fmt: str = typer.Option("json", "--format", "-f", help="فرمت ذخیره: json | md | html | all"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="مسیر فایل خروجی"),
) -> None:
    """جستجوی نام کاربری با Sherlock + استخراج متادیتا و ایمیل‌های مرتبط."""
    _print_header("Username OSINT", target, output)
    with console.status(f"[bold cyan]در حال بررسی '{target}' در پلتفرم‌ها...[/bold cyan]"):
        result = run_sherlock(target=target, sites=sites, proxy=proxy, timeout=timeout, enrich=enrich)
    render_username_results(console, target, result)
    _save_if_requested("username", target, result, output, fmt)


@app.command()
def email(
    target: str = typer.Argument(..., help="آدرس ایمیل هدف (مثال: user@example.com)"),
    breach: bool = typer.Option(False, "--breach", "-b", help="بررسی نشت اطلاعات (HIBP / h8mail)"),
    fmt: str = typer.Option("json", "--format", "-f", help="فرمت ذخیره: json | md | html | all"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="مسیر فایل خروجی"),
) -> None:
    """تحلیل ایمیل: MX/SPF/DMARC، Gravatar، اکانت GitHub و نشت اطلاعات."""
    _print_header("Email OSINT", target, output)
    with console.status(f"[bold cyan]در حال تحلیل ایمیل {target}...[/bold cyan]"):
        result = run_email_osint(target, check_breach=breach)
    render_email_results(console, target, result)
    _save_if_requested("email", target, result, output, fmt)


@app.command()
def phone(
    number: str = typer.Argument(..., help="شماره تلفن با کد کشور (مثال: +989121234567)"),
    scan_social: bool = typer.Option(False, "--social", help="بررسی ثبت‌نام در پلتفرم‌ها (Ignorant)"),
    fmt: str = typer.Option("json", "--format", "-f", help="فرمت ذخیره: json | md | html | all"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="مسیر فایل خروجی"),
) -> None:
    """تحلیل مخابراتی شماره تلفن و تولید لینک مستقیم پیام‌رسان‌ها."""
    _print_header("Phone OSINT", number, output)
    with console.status(f"[bold cyan]در حال تحلیل شماره {number}...[/bold cyan]"):
        result = run_phone_osint(number=number, scan_social=scan_social)
    render_phone_results(console, number, result)
    _save_if_requested("phone", number, result, output, fmt)


@app.command()
def domain(
    target: str = typer.Argument(..., help="نام دامنه هدف (مثال: example.com)"),
    passive_only: bool = typer.Option(True, "--passive/--active", help="حالت پسیو یا اسکن فعال SSL/HTTP"),
    fmt: str = typer.Option("json", "--format", "-f", help="فرمت ذخیره: json | md | html | all"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="مسیر فایل خروجی"),
) -> None:
    """شناسایی کامل دامنه: DoH DNS، امنیت ایمیل، RDAP، crt.sh، Wayback و SSL/HTTP."""
    _print_header("Domain Recon", target, output)
    with console.status(f"[bold cyan]در حال بررسی دامنه {target}...[/bold cyan]"):
        result = run_domain_recon(target=target, passive_only=passive_only)
    render_domain_results(console, target, result)
    _save_if_requested("domain", target, result, output, fmt)


@app.command()
def ip(
    target: str = typer.Argument(..., help="آدرس IP یا نام هاست (مثال: 1.1.1.1)"),
    ports: bool = typer.Option(False, "--ports", help="اسکن پورت‌های رایج و خواندن بنر"),
    fmt: str = typer.Option("json", "--format", "-f", help="فرمت ذخیره: json | md | html | all"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="مسیر فایل خروجی"),
) -> None:
    """بررسی موقعیت جغرافیایی، ASN، RDAP و پورت‌های باز IP."""
    _print_header("IP & Network Recon", target, output)
    with console.status(f"[bold cyan]در حال بررسی IP {target}...[/bold cyan]"):
        result = run_ip_recon(target=target, scan_ports=ports)
    render_ip_results(console, target, result)
    _save_if_requested("ip", target, result, output, fmt)


@app.command()
def meta(
    file_path: Path = typer.Argument(..., help="مسیر فایل یا تصویر برای استخراج متادیتا"),
    fmt: str = typer.Option("json", "--format", "-f", help="فرمت ذخیره: json | md | html | all"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="مسیر فایل خروجی"),
) -> None:
    """استخراج هش‌ها، برچسب‌های EXIF و مختصات GPS از تصویر/فایل."""
    _print_header("Metadata & EXIF Recon", str(file_path), output)
    with console.status("[bold cyan]در حال استخراج متادیتا...[/bold cyan]"):
        result = run_image_metadata(file_path)
    render_image_results(console, result)
    _save_if_requested("meta", str(file_path), result, output, fmt)


@app.command()
def dorks(
    target: str = typer.Argument(..., help="هدف (دامنه، ایمیل، نام کاربری، تلفن یا IP)"),
    target_type: str = typer.Option("auto", "--type", "-t", help="نوع هدف: auto|domain|email|username|phone|ip"),
    fmt: str = typer.Option("json", "--format", "-f", help="فرمت ذخیره: json | md | html | all"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="مسیر فایل خروجی"),
) -> None:
    """تولید کوئری‌های هوشمند Google/GitHub/Shodan Dork."""
    _print_header("OSINT Dork Generator", target, output)
    result = generate_dorks(target, target_type=target_type)
    render_dorks_results(console, result)
    _save_if_requested("dorks", target, result, output, fmt)


@app.command()
def scan(
    user: Optional[str] = typer.Option(None, "--user", "-u", help="نام کاربری هدف"),
    em: Optional[str] = typer.Option(None, "--email", "-e", help="ایمیل هدف"),
    tel: Optional[str] = typer.Option(None, "--phone", help="شماره تلفن هدف"),
    dom: Optional[str] = typer.Option(None, "--domain", "-d", help="دامنه هدف"),
    ip_addr: Optional[str] = typer.Option(None, "--ip", help="آدرس IP هدف"),
    image_path: Optional[Path] = typer.Option(None, "--image", help="فایل تصویر برای تحلیل EXIF"),
    passive_only: bool = typer.Option(True, "--passive/--active", help="حالت پسیو یا اکتیو برای دامنه"),
    ports: bool = typer.Option(False, "--ports", help="اسکن پورت‌های رایج برای IP"),
    breach: bool = typer.Option(False, "--breach", help="بررسی نشت اطلاعات ایمیل"),
    auto_pivot: bool = typer.Option(True, "--auto-pivot/--no-auto-pivot", help="پیگیری خودکار سرنخ‌های کشف‌شده"),
    fmt: str = typer.Option("all", "--format", "-f", help="فرمت خروجی: json | md | html | all"),
    output: Path = typer.Option(Path("sokho_dossier"), "--output", "-o", help="مسیر خروجی گزارش نهایی"),
) -> None:
    """اسکن جامع چندبرداری، همبستگی خودکار و تولید پرونده هوشمند (JSON/MD/HTML)."""
    if not any([user, em, tel, dom, ip_addr, image_path]):
        console.print("[bold red]خطا:[/bold red] حداقل یکی از اهداف (--user, --email, --phone, --domain, --ip, --image) را مشخص کنید.")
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
    with console.status("[bold yellow]در حال اجرای موازی ماژول‌ها، Auto-Pivot و ساخت گراف همبستگی...[/bold yellow]"):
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
    """حالت ویزارد تعاملی برای اجرای گام‌به‌گام تحقیقات OSINT."""
    console.print(Panel("به محیط تعاملی [bold magenta]Sokho Finder v2.0[/bold magenta] خوش آمدید.", border_style="cyan"))
    user = Prompt.ask("نام کاربری (اختیاری)", default="").strip() or None
    em = Prompt.ask("ایمیل (اختیاری)", default="").strip() or None
    tel = Prompt.ask("شماره تلفن با کد کشور (اختیاری)", default="").strip() or None
    dom = Prompt.ask("دامنه (اختیاری)", default="").strip() or None
    ip_addr = Prompt.ask("آدرس IP (اختیاری)", default="").strip() or None
    active = Confirm.ask("آیا اسکن فعال HTTP/SSL روی دامنه انجام شود؟", default=False) if dom else False
    out_name = Prompt.ask("نام فایل خروجی گزارش", default="sokho_dossier")

    if not any([user, em, tel, dom, ip_addr]):
        console.print("[yellow]هیچ هدفی وارد نشد. خروج.[/yellow]")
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
