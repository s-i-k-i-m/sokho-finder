from pathlib import Path

ROOT = Path(__file__).resolve().parent

FILES = {
    "pyproject.toml": r'''
[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[project]
name = "sokho-finder"
version = "0.2.0"
description = "SOKHO Identity OSINT Toolkit"
requires-python = ">=3.10"
dependencies = [
    "typer>=0.12",
    "rich>=13.7",
    "sqlalchemy>=2.0",
    "pydantic>=2.0"
]

[project.optional-dependencies]
postgres = ["psycopg[binary]>=3.2"]

[project.scripts]
sokho = "sokho_finder.cli:app"

[tool.setuptools.packages.find]
include = ["sokho_finder*"]
''',

    "sokho_finder/__init__.py": r'''
__version__ = "0.2.0"
''',

    "sokho_finder/__main__.py": r'''
from sokho_finder.cli import app

if __name__ == "__main__":
    app()
''',

    "sokho_finder/cli.py": r'''
import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from sokho_finder import __version__
from sokho_finder.core.plugin_manager import PluginManager
from sokho_finder.database.repository import ScanRepository

app = typer.Typer(
    name="sokho",
    help="SOKHO Finder - Identity OSINT Toolkit",
    no_args_is_help=True,
)

plugins_app = typer.Typer(help="Manage OSINT plugins")
app.add_typer(plugins_app, name="plugins")

console = Console()
REPORTS_DIR = Path("reports")


@app.callback()
def main():
    """SOKHO Finder CLI."""


@app.command()
def version():
    """Show application version."""
    console.print(f"[bold cyan]SOKHO Finder[/] v{__version__}")


@app.command()
def dashboard():
    """Show project dashboard."""
    manager = PluginManager()
    plugins = manager.load_plugins()

    table = Table(title="SOKHO Finder Dashboard")
    table.add_column("Component")
    table.add_column("Status")

    table.add_row("Application", "Ready")
    table.add_row("Plugin system", "Ready")
    table.add_row("Database", "Ready")
    table.add_row("Loaded plugins", str(len(plugins)))

    console.print(table)


@plugins_app.command("list")
def list_plugins():
    """List available plugins."""
    manager = PluginManager()
    plugins = manager.load_plugins()

    table = Table(title="Available Plugins")
    table.add_column("Plugin")
    table.add_column("Description")
    table.add_column("Version")

    for plugin in plugins:
        table.add_row(
            plugin.name,
            plugin.description,
            plugin.version,
        )

    console.print(table)


@app.command()
def scan(
    target: str = typer.Argument(..., help="Username or email address"),
    module: str = typer.Option(
        "username",
        "--module",
        "-m",
        help="Plugin to use: username or email",
    ),
):
    """Run an identity OSINT plugin."""
    manager = PluginManager()
    plugins = manager.load_plugins()

    plugin = manager.get_plugin(module)

    if plugin is None:
        console.print(f"[red]Plugin not found: {module}[/]")
        raise typer.Exit(1)

    console.print(
        f"[bold cyan]Running {plugin.name}[/] for [yellow]{target}[/]"
    )

    try:
        result = plugin.run(target)
    except ValueError as exc:
        console.print(f"[red]Input error: {exc}[/]")
        raise typer.Exit(1)
    except Exception as exc:
        console.print(f"[red]Plugin error: {exc}[/]")
        raise typer.Exit(1)

    repository = ScanRepository()
    scan_id = repository.save(
        target=target,
        module=plugin.name,
        result=result,
    )

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    report_path = REPORTS_DIR / f"scan_{scan_id}.json"

    report_path.write_text(
        json.dumps(result, ensure_ascii=False, indent=4),
        encoding="utf-8",
    )

    console.print(f"[green]Scan completed. ID: {scan_id}[/]")
    console.print(f"Report: {report_path}")

    if result.get("findings"):
        table = Table(title="Findings")
        table.add_column("Source")
        table.add_column("Status")
        table.add_column("URL")

        for finding in result["findings"]:
            table.add_row(
                str(finding.get("source", "")),
                str(finding.get("status", "")),
                str(finding.get("url", "")),
            )

        console.print(table)
    else:
        console.print("[yellow]No findings returned by this plugin.[/]")


@app.command()
def history(
    limit: int = typer.Option(20, min=1, max=500),
):
    """Show previous scans."""
    records = ScanRepository().history(limit)

    table = Table(title="Scan History")
    table.add_column("ID")
    table.add_column("Target")
    table.add_column("Module")
    table.add_column("Date")

    for record in records:
        table.add_row(
            str(record["id"]),
            record["target"],
            record["module"],
            record["created_at"],
        )

    console.print(table)


@app.command()
def report(scan_id: int):
    """Display a saved JSON report."""
    path = REPORTS_DIR / f"scan_{scan_id}.json"

    if not path.exists():
        console.print("[red]Report not found.[/]")
        raise typer.Exit(1)

    console.print(path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    app()
''',

    "sokho_finder/core/__init__.py": "",

    "sokho_finder/core/plugin_base.py": r'''
from abc import ABC, abstractmethod


class BasePlugin(ABC):
    name = "base"
    description = "Base SOKHO plugin"
    version = "1.0.0"

    @abstractmethod
    def run(self, target: str) -> dict:
        """Run the plugin against the supplied target."""
        raise NotImplementedError
''',

    "sokho_finder/core/plugin_manager.py": r'''
from sokho_finder.plugins.identity.username import UsernamePlugin
from sokho_finder.plugins.identity.email import EmailPlugin


class PluginManager:
    def __init__(self):
        self._plugins = {}

    def load_plugins(self):
        plugin_classes = [
            UsernamePlugin,
            EmailPlugin,
        ]

        for plugin_class in plugin_classes:
            plugin = plugin_class()
            self._plugins[plugin.name] = plugin

        return list(self._plugins.values())

    def get_plugin(self, name: str):
        if not self._plugins:
            self.load_plugins()

        return self._plugins.get(name.lower())
''',

    "sokho_finder/database/__init__.py": "",

    "sokho_finder/database/connection.py": r'''
import os

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

DATABASE_URL = os.getenv(
    "SOKHO_DATABASE_URL",
    "sqlite:///./database/sokho.db",
)


class Base(DeclarativeBase):
    pass


engine_options = {"pool_pre_ping": True}

if DATABASE_URL.startswith("sqlite"):
    engine_options["connect_args"] = {"check_same_thread": False}

engine = create_engine(
    DATABASE_URL,
    **engine_options,
)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)


def initialize_database():
    from sokho_finder.database.models import ScanRecord

    Base.metadata.create_all(bind=engine)
''',

    "sokho_finder/database/models.py": r'''
from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from sokho_finder.database.connection import Base


class ScanRecord(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        autoincrement=True,
    )

    target: Mapped[str] = mapped_column(String(500), index=True)
    module: Mapped[str] = mapped_column(String(100), index=True)
    result_json: Mapped[str] = mapped_column(Text)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
    )
''',

    "sokho_finder/database/repository.py": r'''
import json

from sqlalchemy import select

from sokho_finder.database.connection import (
    SessionLocal,
    initialize_database,
)
from sokho_finder.database.models import ScanRecord


class ScanRepository:
    def __init__(self):
        initialize_database()

    def save(self, target: str, module: str, result: dict) -> int:
        with SessionLocal() as session:
            record = ScanRecord(
                target=target,
                module=module,
                result_json=json.dumps(
                    result,
                    ensure_ascii=False,
                ),
            )

            session.add(record)
            session.commit()
            session.refresh(record)

            return record.id

    def history(self, limit: int = 20) -> list[dict]:
        with SessionLocal() as session:
            statement = (
                select(ScanRecord)
                .order_by(ScanRecord.id.desc())
                .limit(limit)
            )

            records = session.scalars(statement).all()

            return [
                {
                    "id": record.id,
                    "target": record.target,
                    "module": record.module,
                    "created_at": (
                        record.created_at.isoformat()
                        if record.created_at
                        else ""
                    ),
                    "result": json.loads(record.result_json),
                }
                for record in records
            ]
''',

    "sokho_finder/plugins/__init__.py": "",

    "sokho_finder/plugins/identity/__init__.py": "",

    "sokho_finder/plugins/identity/username.py": r'''
import re
import shutil
import subprocess
from datetime import datetime, timezone

from sokho_finder.core.plugin_base import BasePlugin


class UsernamePlugin(BasePlugin):
    name = "username"
    description = "Search public username profiles using installed tools"
    version = "1.0.0"

    def run(self, target: str) -> dict:
        target = target.strip()

        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", target):
            raise ValueError(
                "Username must contain only letters, numbers, dots, "
                "underscores or hyphens (maximum 64 characters)."
            )

        findings = []
        tool_results = []

        sherlock = shutil.which("sherlock")
        if sherlock:
            output_dir = "reports/username"
            command = [
                sherlock,
                "--no-color",
                "--timeout", "15",
                target,
            ]

            tool_results.append(
                self._run_tool("sherlock", command, 300)
            )
        else:
            tool_results.append({
                "tool": "sherlock",
                "success": False,
                "error": "Sherlock executable not found",
            })

        maigret = shutil.which("maigret")
        if maigret:
            command = [
                maigret,
                "--no-progressbar",
                "--timeout", "15",
                "--no-recursion",
                "--no-extracting",
                target,
            ]

            tool_results.append(
                self._run_tool("maigret", command, 600)
            )
        else:
            tool_results.append({
                "tool": "maigret",
                "success": False,
                "error": "Maigret executable not found",
            })

        return {
            "target": target,
            "module": self.name,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "findings": findings,
            "tool_results": tool_results,
            "notice": (
                "Tool output is preserved for review. "
                "A username match is not proof of identity."
            ),
        }

    @staticmethod
    def _run_tool(name: str, command: list[str], timeout: int) -> dict:
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )

            return {
                "tool": name,
                "success": result.returncode == 0,
                "returncode": result.returncode,
                "stdout": result.stdout[-10000:],
                "stderr": result.stderr[-3000:],
            }

        except subprocess.TimeoutExpired:
            return {
                "tool": name,
                "success": False,
                "error": f"{name} timed out",
            }
''',

    "sokho_finder/plugins/identity/email.py": r'''
import re
from datetime import datetime, timezone

from sokho_finder.core.plugin_base import BasePlugin


class EmailPlugin(BasePlugin):
    name = "email"
    description = "Validate and normalize an email identifier"
    version = "1.0.0"

    def run(self, target: str) -> dict:
        email = target.strip()

        pattern = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"

        if not re.fullmatch(pattern, email):
            raise ValueError("Invalid email address format.")

        local, domain = email.rsplit("@", 1)

        return {
            "target": email,
            "module": self.name,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "normalized": f"{local}@{domain.lower()}",
            "domain": domain.lower(),
            "findings": [],
            "notice": (
                "This initial plugin performs format validation only. "
                "It does not verify mailbox ownership or access accounts."
            ),
        }
''',

    "README.md": r'''
# SOKHO Finder

Identity-focused OSINT toolkit with a plugin-based architecture.

## Features

- CLI interface
- Plugin manager
- Username plugin with optional Sherlock and Maigret integration
- Email format validation
- SQLite database by default
- PostgreSQL support through SQLAlchemy
- JSON reports
- Scan history

## Run

```bash
python -m pip install -e .
sokho dashboard
sokho plugins list
sokho scan example_username --module username
sokho scan person@example.com --module email
sokho history