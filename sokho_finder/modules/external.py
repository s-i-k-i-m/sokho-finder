"""Adapters for external OSINT CLI tools.

Each adapter builds the tool's command line, runs it through
``core.tools.run`` and converts stdout into :class:`Finding` objects.
Parsers are deliberately tolerant: tools change their output format
between releases, so anything unparsable is reported instead of crashing.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from ..core import tools
from ..core.engine import Engine
from ..core.module_manager import is_module_enabled
from ..models import (
    CONFIDENCE_HIGH,
    ERROR,
    FOUND,
    INFO,
    NOT_FOUND,
    UNKNOWN,
    Finding,
)

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

COLON_URL_RE = re.compile(r"\[\+\]\s*(.+?):\s*(https?://\S+)")
PLUS_TOKEN_RE = re.compile(r"\[\+\]\s*([^\s]+)")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HOST_RE = re.compile(r"^(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+[A-Za-z]{2,}$")

TOOL_TIMEOUTS = {
    "sherlock": 300.0,
    "maigret": 600.0,
    "holehe": 300.0,
    "theharvester": 240.0,
    "subfinder": 180.0,
    "phoneinfoga": 180.0,
    "exiftool": 120.0,
}


def _clean(text: str) -> str:
    return ANSI_RE.sub("", text or "")


def _command(tool_name: str, executable: str, kind: str, target: str, engine: Engine) -> List[str]:
    timeout = str(int(engine.timeout))

    if tool_name == "sherlock":
        return [executable, "--no-color", "--timeout", timeout, "--print-found", target]
    if tool_name == "maigret":
        return [
            executable,
            "--no-color",
            "--no-progressbar",
            "--timeout",
            timeout,
            "--no-recursion",
            "--no-extracting",
            target,
        ]
    if tool_name == "holehe":
        return [executable, target, "--no-color"]
    if tool_name == "theharvester":
        return [executable, "-d", target, "-b", "duckduckgo,bing,crtsh", "-l", "100"]
    if tool_name == "subfinder":
        return [executable, "-d", target, "-silent", "-timeout", timeout]
    if tool_name == "phoneinfoga":
        return [executable, "scan", "-n", target]
    if tool_name == "exiftool":
        return [executable, "-json", "-n", target]
    return [executable, target]


def _finding(
    module: str,
    target: str,
    platform: str,
    status: str = FOUND,
    url: str = "",
    detail: str = "",
    confidence: str = CONFIDENCE_HIGH,
) -> Finding:
    return Finding(
        module=module,
        target=target,
        platform=platform,
        status=status,
        url=url,
        detail=detail,
        confidence=confidence,
    )


# --------------------------------------------------------------------------
# Parsers
# --------------------------------------------------------------------------
def parse_colon_urls(module: str, target: str, output: str) -> List[Finding]:
    findings: List[Finding] = []
    seen: set[Tuple[str, str]] = set()
    for match in COLON_URL_RE.finditer(_clean(output)):
        platform, url = match.group(1).strip(), match.group(2).strip()
        key = (platform.lower(), url)
        if key in seen:
            continue
        seen.add(key)
        findings.append(_finding(module, target, platform, FOUND, url))
    return findings


def parse_holehe(module: str, target: str, output: str) -> List[Finding]:
    findings: List[Finding] = []
    seen: set[str] = set()
    for match in PLUS_TOKEN_RE.finditer(_clean(output)):
        site = match.group(1).strip().rstrip(".,;")
        if not site or site.startswith("http") or "." not in site or site in seen:
            continue
        seen.add(site)
        findings.append(
            _finding(module, target, site, FOUND, f"https://{site}", "registered account")
        )
    return findings


def parse_theharvester(module: str, target: str, output: str) -> List[Finding]:
    text = _clean(output)
    findings: List[Finding] = []

    for email in sorted(set(EMAIL_RE.findall(text))):
        findings.append(_finding(module, target, "email", FOUND, f"mailto:{email}", email))

    hosts = set()
    for line in text.splitlines():
        candidate = line.strip().strip("[]").strip()
        if candidate and HOST_RE.match(candidate) and candidate.endswith(target):
            hosts.add(candidate.lower())
    for host in sorted(hosts):
        findings.append(_finding(module, target, "host", FOUND, f"https://{host}", host))

    for ip in sorted(set(IPV4_RE.findall(text))):
        findings.append(_finding(module, target, "ip", FOUND, "", ip))

    return findings


def parse_subfinder(module: str, target: str, output: str) -> List[Finding]:
    findings: List[Finding] = []
    for line in _clean(output).splitlines():
        host = line.strip().lower()
        if HOST_RE.match(host):
            findings.append(_finding(module, target, "subdomain", FOUND, f"https://{host}", host))
    return findings


def parse_phoneinfoga(module: str, target: str, output: str) -> List[Finding]:
    findings: List[Finding] = []
    for line in _clean(output).splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        lowered = stripped.lower()
        if lowered.startswith("url:"):
            url = stripped.split(":", 1)[1].strip()
            findings.append(_finding(module, target, "footprint", FOUND, url, "phoneinfoga footprint"))
        elif lowered.startswith(("infos:", "info:", "carrier:", "country:")):
            findings.append(_finding(module, target, "metadata", INFO, detail=stripped))
    return findings


def parse_exiftool(module: str, target: str, output: str) -> List[Finding]:
    findings: List[Finding] = []
    try:
        payload = json.loads(output)
    except (ValueError, TypeError):
        return findings

    if not isinstance(payload, list) or not payload:
        return findings
    data = payload[0]
    if not isinstance(data, dict):
        return findings

    interesting = (
        "Make", "Model", "LensModel", "Software", "Artist", "Author",
        "Creator", "DateTimeOriginal", "CreateDate", "ModifyDate",
        "GPSLatitude", "GPSLongitude", "GPSAltitude", "SerialNumber",
        "OwnerName", "HostComputer", "DocumentID",
    )
    gps_lat = data.get("GPSLatitude")
    gps_lon = data.get("GPSLongitude")

    for key in interesting:
        if key in data and data[key] not in (None, "", 0):
            findings.append(
                _finding(module, target, key, INFO, detail=f"{key}: {data[key]}")
            )

    if gps_lat is not None and gps_lon is not None:
        findings.append(
            _finding(
                module,
                target,
                "GPS",
                FOUND,
                f"https://www.google.com/maps?q={gps_lat},{gps_lon}",
                f"{gps_lat}, {gps_lon}",
            )
        )
    return findings


PARSERS = {
    "sherlock": parse_colon_urls,
    "maigret": parse_colon_urls,
    "holehe": parse_holehe,
    "theharvester": parse_theharvester,
    "subfinder": parse_subfinder,
    "phoneinfoga": parse_phoneinfoga,
    "exiftool": parse_exiftool,
}


# --------------------------------------------------------------------------
# Runner
# --------------------------------------------------------------------------
def run_external(tool_name: str, kind: str, target: str, engine: Engine) -> bool:
    """Run one external tool for ``target`` and feed findings to ``engine``."""

    tool = tools.get(tool_name)
    if tool is None:
        engine.add(_finding("external", target, tool_name, INFO, detail="unknown tool"))
        return False

    if not is_module_enabled(tool.name):
        engine.add(
            _finding(
                "external",
                target,
                tool.name,
                INFO,
                detail=f"{tool.name} is disabled (sokho modules enable {tool.name})",
            )
        )
        return False

    if kind not in tool.targets:
        engine.add(
            _finding(
                "external",
                target,
                tool.name,
                INFO,
                detail=f"{tool.name} does not support {kind} targets",
            )
        )
        return False

    executable = tools.resolve(tool.name)
    if not executable:
        engine.add(
            _finding(
                "external",
                target,
                tool.name,
                INFO,
                detail=f"not installed | {tool.install_command}",
            )
        )
        return False

    if kind == "file" and not Path(target).is_file():
        engine.add(_finding("external", target, tool.name, ERROR, detail="file not found"))
        return False

    engine.log(f"[dim]running {tool.name}: {tool.description}[/dim]")
    command = _command(tool.name, executable, kind, target, engine)
    returncode, stdout, stderr = tools.run(command, timeout=TOOL_TIMEOUTS.get(tool.name, 240.0))

    if returncode == 127:
        engine.add(
            _finding(
                "external",
                target,
                tool.name,
                INFO,
                detail=f"not installed | {tool.install_command}",
            )
        )
        return False
    if returncode == 124:
        engine.add(
            _finding("external", target, tool.name, ERROR, detail="timed out", confidence="low")
        )
        return False

    parser = PARSERS.get(tool.name)
    findings = parser(tool.name, target, stdout) if parser else []

    if not findings:
        lines = [line.strip() for line in (stderr or stdout).splitlines() if line.strip()]
        message = re.sub(r"\s+", " ", lines[-1] if lines else "no results")[:160]
        detail = f"no parsable output ({message})"
        combined = (stdout + " " + stderr).lower()
        if tool.name in ("sherlock", "maigret") and any(
            hint in combined
            for hint in ("data file", "connection", "timed out", "ssl", "certificate")
        ):
            detail += " - the tool needs network access to download its site database"
        engine.add(
            _finding(
                tool.name,
                target,
                tool.name,
                UNKNOWN if returncode == 0 else ERROR,
                detail=detail,
            )
        )
        return returncode == 0

    for finding in findings:
        engine.add(finding)

    if returncode != 0 and engine.verbose:
        engine.log(f"[yellow]{tool.name} exited with code {returncode}[/yellow]")
    return True


def run_tools(names: Sequence[str], kind: str, target: str, engine: Engine) -> None:
    for name in names:
        run_external(name, kind, target, engine)
