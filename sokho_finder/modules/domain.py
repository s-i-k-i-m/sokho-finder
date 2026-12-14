"""Domain OSINT: DNS, RDAP/WHOIS, HTTP fingerprint, certificate transparency."""
from __future__ import annotations

import json
import re
import shutil
import socket
import subprocess
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from ..core.engine import Engine
from ..core.http import fetch, quote
from ..models import ERROR, FOUND, INFO, NOT_FOUND, UNKNOWN, Finding

DNS_ENDPOINT = "https://dns.google/resolve"
DNS_FALLBACK_ENDPOINT = "https://cloudflare-dns.com/dns-query"
DOMAIN_RE = re.compile(r"^(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}$")
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

_DNS_CACHE: Dict[Tuple[str, str], List[str]] = {}
_DOH_AVAILABLE: Optional[bool] = None


def normalize_domain(value: str) -> str:
    value = value.strip().lower()
    if "://" in value:
        value = value.split("://", 1)[1]
    value = value.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    value = value.split(":", 1)[0]
    if value.startswith("www."):
        value = value[4:]
    return value.strip().rstrip(".")


def _doh_query(
    endpoint: str, name: str, rtype: str, timeout: float
) -> Optional[List[str]]:
    """Return record values, or ``None`` when the endpoint is unreachable."""

    query = f"{endpoint}?name={quote(name)}&type={quote(rtype)}"
    response = fetch(
        query,
        timeout=timeout,
        insecure=False,
        headers={"Accept": "application/dns-json"},
    )
    if response.status != 200:
        return None
    payload = response.json() or {}
    answers = payload.get("Answer") or []
    values: List[str] = []
    for answer in answers:
        data = answer.get("data")
        if data:
            values.append(str(data).strip().strip('"'))
    return values


def _system_query(name: str, rtype: str, timeout: float = 8.0) -> List[str]:
    """Resolve with the OS resolver (works even when DoH is blocked)."""

    if rtype in ("A", "AAAA"):
        family = socket.AF_INET if rtype == "A" else socket.AF_INET6
        try:
            infos = socket.getaddrinfo(name, None, family, socket.SOCK_STREAM)
        except (socket.gaierror, OSError):
            return []
        return sorted({info[4][0] for info in infos})

    executable = shutil.which("nslookup")
    if not executable:
        return []

    try:
        completed = subprocess.run(
            [executable, f"-type={rtype}", name],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []

    if rtype == "TXT":
        # nslookup wraps long TXT records onto the next line inside quotes.
        quoted = [value.strip() for value in re.findall(r'"([^"]*)"', completed.stdout)]
        values = [value for value in quoted if value]
        if values:
            return values

    values = []
    for line in completed.stdout.splitlines():
        lowered = line.lower()

        if rtype == "MX" and "mail exchanger" in lowered:
            match = re.search(
                r"preference\s*=\s*(\d+)\s*,\s*mail exchanger\s*=\s*(\S+)",
                line,
                re.IGNORECASE,
            )
            if match:
                values.append(f"{match.group(1)} {match.group(2).rstrip('.')}")
            continue

        if rtype == "NS" and "nameserver" in lowered:
            match = re.search(r"nameserver\s*=\s*(\S+)", line, re.IGNORECASE)
            if match:
                values.append(match.group(1).rstrip("."))
            continue

        if rtype == "CNAME" and "canonical name" in lowered:
            match = re.search(r"canonical name\s*=\s*(\S+)", line, re.IGNORECASE)
            if match:
                values.append(match.group(1).rstrip("."))
            continue

        if rtype == "TXT" and "text =" in lowered:
            values.append(line.split("text =", 1)[1].strip().strip('"'))

    return values


def dns_query(name: str, rtype: str, timeout: float = 10.0) -> List[str]:
    """Resolve a record: OS resolver first, DoH as a fallback (cached)."""

    global _DOH_AVAILABLE

    key = (name.lower(), rtype.upper())
    if key in _DNS_CACHE:
        return list(_DNS_CACHE[key])

    values = _system_query(name, rtype, timeout=min(timeout, 8.0))

    if not values and _DOH_AVAILABLE is not False:
        probe_timeout = min(timeout, 6.0)
        probe = _doh_query(DNS_ENDPOINT, name, rtype, probe_timeout)
        if probe is None:
            probe = _doh_query(DNS_FALLBACK_ENDPOINT, name, rtype, probe_timeout)
        if probe is None:
            _DOH_AVAILABLE = False
        else:
            _DOH_AVAILABLE = True
            values = probe

    _DNS_CACHE[key] = values
    return list(values)


def dns_records(
    domain: str,
    engine: Engine,
    module: str = "domain",
    types: Sequence[str] = ("A", "AAAA", "NS", "MX", "TXT"),
) -> None:
    for rtype in types:
        values = dns_query(domain, rtype, timeout=engine.timeout)
        if values:
            engine.add(
                Finding(
                    module=module,
                    target=domain,
                    platform=f"DNS {rtype}",
                    status=INFO,
                    detail=" | ".join(values)[:400],
                    extra={"records": values},
                )
            )
        else:
            engine.add(
                Finding(
                    module=module,
                    target=domain,
                    platform=f"DNS {rtype}",
                    status=NOT_FOUND,
                    detail=f"no {rtype} record",
                )
            )

    dmarc = dns_query(f"_dmarc.{domain}", "TXT", timeout=engine.timeout)
    if dmarc:
        engine.add(
            Finding(
                module=module,
                target=domain,
                platform="DMARC",
                status=INFO,
                detail=" | ".join(dmarc)[:300],
            )
        )
    else:
        engine.add(
            Finding(
                module=module,
                target=domain,
                platform="DMARC",
                status=NOT_FOUND,
                detail="no _dmarc TXT record",
            )
        )


def _rdap(domain: str, engine: Engine, module: str) -> bool:
    response = fetch(
        f"https://rdap.org/domain/{quote(domain)}",
        timeout=max(20.0, engine.timeout),
        insecure=False,
    )
    payload = response.json()
    if response.status != 200 or not isinstance(payload, dict):
        return False

    events = {
        str(event.get("eventAction")): str(event.get("eventDate"))
        for event in payload.get("events", [])
        if isinstance(event, dict)
    }

    registrar = ""
    for entity in payload.get("entities", []):
        if not isinstance(entity, dict):
            continue
        if "registrar" in (entity.get("roles") or []):
            vcard = entity.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) > 1:
                for item in vcard[1]:
                    if isinstance(item, list) and item and item[0] == "fn" and len(item) > 3:
                        registrar = str(item[3])
                        break

    nameservers = [
        str(server.get("ldhName", "")).lower()
        for server in payload.get("nameservers", [])
        if isinstance(server, dict) and server.get("ldhName")
    ]

    if registrar:
        engine.add(
            Finding(
                module=module,
                target=domain,
                platform="Registrar",
                status=INFO,
                detail=registrar,
            )
        )
    for label, key in (("Registration", "registration"), ("Expiration", "expiration"), ("Last changed", "last changed")):
        if key in events:
            engine.add(
                Finding(
                    module=module,
                    target=domain,
                    platform=label,
                    status=INFO,
                    detail=events[key],
                )
            )
    statuses = payload.get("status") or []
    if statuses:
        engine.add(
            Finding(
                module=module,
                target=domain,
                platform="Domain status",
                status=INFO,
                detail=" | ".join(str(item) for item in statuses),
            )
        )
    if nameservers:
        engine.add(
            Finding(
                module=module,
                target=domain,
                platform="Nameservers",
                status=INFO,
                detail=" | ".join(nameservers),
                extra={"nameservers": nameservers},
            )
        )
    return True


def _whois_query(server: str, query: str, timeout: float = 12.0) -> str:
    with socket.create_connection((server, 43), timeout=timeout) as sock:
        sock.sendall((query + "\r\n").encode("utf-8", "replace"))
        chunks: List[bytes] = []
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
    return b"".join(chunks).decode("utf-8", "replace")


def _whois(domain: str, engine: Engine, module: str) -> bool:
    tld = domain.rsplit(".", 1)[-1]
    try:
        referral_text = _whois_query("whois.iana.org", tld)
    except OSError:
        return False

    match = re.search(r"^refer:\s*(\S+)", referral_text, re.IGNORECASE | re.MULTILINE)
    if not match:
        return False

    server = match.group(1).strip()
    try:
        text = _whois_query(server, domain)
    except OSError:
        return False

    # Follow the registrar referral once for thin registries (.com/.net).
    registrar_server = re.search(
        r"^Registrar WHOIS Server:\s*(\S+)", text, re.IGNORECASE | re.MULTILINE
    )
    if registrar_server and "Creation Date" not in text:
        try:
            text = _whois_query(registrar_server.group(1).strip(), domain)
        except OSError:
            pass

    def field(names: Iterable[str]) -> str:
        for name in names:
            found = re.search(
                rf"^{re.escape(name)}\s*:\s*(.+)$", text, re.IGNORECASE | re.MULTILINE
            )
            if found:
                return found.group(1).strip()
        return ""

    mapping = (
        ("Registrar", ("Registrar", "Sponsoring Registrar")),
        ("Registration", ("Creation Date", "Created On", "created")),
        ("Expiration", ("Registry Expiry Date", "Expiration Date", "paid-till")),
        ("Updated", ("Updated Date", "Last Modified")),
        ("Registrant", ("Registrant Organization", "Registrant Organisation", "org")),
        ("Country", ("Registrant Country", "country")),
    )

    wrote = False
    for label, names in mapping:
        value = field(names)
        if value:
            engine.add(
                Finding(
                    module=module,
                    target=domain,
                    platform=f"WHOIS {label}",
                    status=INFO,
                    detail=value[:300],
                )
            )
            wrote = True
    return wrote


def _http_probe(domain: str, engine: Engine, module: str) -> None:
    for scheme in ("https", "http"):
        response = fetch(
            f"{scheme}://{domain}/",
            timeout=engine.timeout,
            insecure=engine.insecure,
            max_bytes=400_000,
        )
        if response.status == 0:
            continue
        title = ""
        match = TITLE_RE.search(response.text or "")
        if match:
            title = re.sub(r"\s+", " ", match.group(1)).strip()[:120]
        server = response.headers.get("server", "")
        powered = response.headers.get("x-powered-by", "")
        detail = f"HTTP {response.status}"
        if server:
            detail += f" | server={server}"
        if powered:
            detail += f" | x-powered-by={powered}"
        if title:
            detail += f" | title={title}"
        engine.add(
            Finding(
                module=module,
                target=domain,
                platform=f"HTTP ({scheme})",
                status=INFO,
                url=response.url,
                detail=detail[:400],
                extra={"status": response.status, "server": server, "title": title},
            )
        )
        return

    engine.add(
        Finding(
            module=module,
            target=domain,
            platform="HTTP",
            status=UNKNOWN,
            detail="no response on http or https",
        )
    )


def _well_known(domain: str, engine: Engine, module: str) -> None:
    for path, label in (
        ("/robots.txt", "robots.txt"),
        ("/.well-known/security.txt", "security.txt"),
        ("/sitemap.xml", "sitemap.xml"),
    ):
        response = fetch(
            f"https://{domain}{path}",
            timeout=engine.timeout,
            insecure=engine.insecure,
            max_bytes=200_000,
        )
        if response.status == 200 and response.text.strip():
            engine.add(
                Finding(
                    module=module,
                    target=domain,
                    platform=label,
                    status=FOUND,
                    url=f"https://{domain}{path}",
                    detail=f"{len(response.text)} bytes",
                )
            )


def _certificate_transparency(
    domain: str, engine: Engine, module: str, limit: int = 150
) -> None:
    response = fetch(
        f"https://crt.sh/?q=%25.{quote(domain)}&output=json",
        timeout=max(20.0, engine.timeout),
        insecure=False,
        max_bytes=8_000_000,
    )
    if response.status != 200:
        engine.add(
            Finding(
                module=module,
                target=domain,
                platform="crt.sh",
                status=UNKNOWN,
                detail=f"certificate transparency lookup failed (HTTP {response.status})",
            )
        )
        return

    try:
        rows = json.loads(response.text)
    except (ValueError, TypeError):
        engine.add(
            Finding(
                module=module,
                target=domain,
                platform="crt.sh",
                status=UNKNOWN,
                detail="crt.sh returned non-JSON output",
            )
        )
        return

    names: set[str] = set()
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        for name in str(row.get("name_value", "")).splitlines():
            candidate = name.strip().lower().lstrip("*.")
            if candidate.endswith(domain) and candidate != domain and DOMAIN_RE.match(candidate):
                names.add(candidate)

    if not names:
        engine.add(
            Finding(
                module=module,
                target=domain,
                platform="crt.sh",
                status=NOT_FOUND,
                detail="no subdomains in certificate transparency logs",
            )
        )
        return

    engine.add(
        Finding(
            module=module,
            target=domain,
            platform="crt.sh",
            status=INFO,
            detail=f"{len(names)} unique subdomain(s) in CT logs",
        )
    )
    for name in sorted(names)[:limit]:
        engine.add(
            Finding(
                module=module,
                target=domain,
                platform="subdomain",
                status=FOUND,
                url=f"https://{name}",
                detail=name,
                extra={"source": "crt.sh"},
            )
        )


def scan_domain(domain: str, engine: Engine, subdomains: bool = True) -> None:
    domain = normalize_domain(domain)
    if not DOMAIN_RE.match(domain):
        engine.add(
            Finding(
                module="domain",
                target=domain,
                platform="validation",
                status=ERROR,
                detail="not a valid domain name",
            )
        )
        return

    engine.add(
        Finding(
            module="domain",
            target=domain,
            platform="target",
            status=INFO,
            detail=f"normalized domain: {domain}",
        )
    )

    dns_records(domain, engine, module="domain")
    if not _rdap(domain, engine, "domain"):
        if not _whois(domain, engine, "domain"):
            engine.add(
                Finding(
                    module="domain",
                    target=domain,
                    platform="WHOIS/RDAP",
                    status=UNKNOWN,
                    detail="no registration data available",
                )
            )
    _http_probe(domain, engine, "domain")
    _well_known(domain, engine, "domain")
    if subdomains:
        _certificate_transparency(domain, engine, "domain")
