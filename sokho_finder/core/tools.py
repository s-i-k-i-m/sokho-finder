"""Registry and runner for external OSINT tools.

SOKHO Finder works on its own, but it can also orchestrate the classic
OSINT CLI tools (Sherlock, Maigret, holehe, theHarvester, subfinder,
phoneinfoga, exiftool).  This module knows where to find them and how to
run them safely; parsing lives in ``sokho_finder.modules.external``.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple


@dataclass(frozen=True)
class ExternalTool:
    name: str
    description: str
    targets: Tuple[str, ...]
    commands: Tuple[str, ...]
    kind: str  # pip | go | winget | binary
    package: str = ""
    install: str = ""

    @property
    def install_command(self) -> str:
        if self.install:
            return self.install
        if self.kind == "pip" and self.package:
            return f"pip install {self.package}"
        return ""


TOOLS: Dict[str, ExternalTool] = {
    "sherlock": ExternalTool(
        name="sherlock",
        description="Hunt a username across 400+ social networks.",
        targets=("username",),
        commands=("sherlock",),
        kind="pip",
        package="sherlock-project",
    ),
    "maigret": ExternalTool(
        name="maigret",
        description="Deep username reconnaissance with report generation.",
        targets=("username",),
        commands=("maigret",),
        kind="pip",
        package="maigret",
    ),
    "holehe": ExternalTool(
        name="holehe",
        description="Check where an email address is registered (120+ sites).",
        targets=("email",),
        commands=("holehe",),
        kind="pip",
        package="holehe",
    ),
    "theharvester": ExternalTool(
        name="theharvester",
        description="Collect emails, hosts and subdomains for a domain.",
        targets=("domain",),
        commands=("theHarvester", "theharvester"),
        kind="pip",
        package="theHarvester",
    ),
    "subfinder": ExternalTool(
        name="subfinder",
        description="Fast passive subdomain enumeration.",
        targets=("domain",),
        commands=("subfinder",),
        kind="go",
        package="github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
        install="go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    ),
    "phoneinfoga": ExternalTool(
        name="phoneinfoga",
        description="Phone number OSINT scanner (carrier, footprinting).",
        targets=("phone",),
        commands=("phoneinfoga",),
        kind="go",
        package="github.com/sundowndev/phoneinfoga/v2/cmd/phoneinfoga@latest",
        install="go install github.com/sundowndev/phoneinfoga/v2/cmd/phoneinfoga@latest",
    ),
    "exiftool": ExternalTool(
        name="exiftool",
        description="Read EXIF/metadata from images and documents.",
        targets=("file",),
        commands=("exiftool",),
        kind="winget",
        package="PhilHarvey.ExifTool",
        install="winget install PhilHarvey.ExifTool",
    ),
}

ALIASES = {
    "theHarvester": "theharvester",
    "the-harvester": "theharvester",
    "harvester": "theharvester",
    "phone-infoga": "phoneinfoga",
    "exif": "exiftool",
}


def normalize(name: str) -> str:
    cleaned = name.strip()
    return ALIASES.get(cleaned, ALIASES.get(cleaned.lower(), cleaned.lower()))


def get(name: str) -> Optional[ExternalTool]:
    return TOOLS.get(normalize(name))


def _local_candidates(command: str) -> List[Path]:
    """Look next to the running interpreter (virtualenv ``Scripts``)."""

    roots = [Path(sys.executable).resolve().parent]
    if sys.prefix != sys.base_prefix:
        roots.append(Path(sys.prefix) / "Scripts")
        roots.append(Path(sys.prefix) / "bin")

    candidates: List[Path] = []
    for root in roots:
        for suffix in (".exe", ".cmd", ".bat", ""):
            candidates.append(root / f"{command}{suffix}")
    return candidates


def resolve(name: str) -> Optional[str]:
    """Return the executable path for a tool, or ``None`` if missing."""

    tool = get(name)
    if tool is None:
        return None

    for command in tool.commands:
        found = shutil.which(command)
        if found:
            return found
        for candidate in _local_candidates(command):
            if candidate.is_file():
                return str(candidate)
    return None


def availability() -> Dict[str, Optional[str]]:
    return {name: resolve(name) for name in TOOLS}


def run(
    command: Sequence[str], timeout: float = 300.0
) -> Tuple[int, str, str]:
    """Run a tool, returning ``(returncode, stdout, stderr)``.

    ``124`` means the tool timed out, ``127`` means it is not installed.
    """

    try:
        completed = subprocess.run(
            list(command),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return completed.returncode, completed.stdout or "", completed.stderr or ""
    except FileNotFoundError:
        return 127, "", "executable not found"
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or ""
        stderr = exc.stderr or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", "replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", "replace")
        return 124, stdout, stderr or "timed out"
    except OSError as exc:  # pragma: no cover - platform specific
        return 126, "", str(exc)
