"""IP address OSINT: geolocation, ASN/org, RDAP and reverse DNS."""
from __future__ import annotations

import ipaddress
import socket
from typing import Any, Dict

from ..core.http import fetch, quote
from ..core.engine import Engine
from ..models import ERROR, FOUND, INFO, NOT_FOUND, UNKNOWN, Finding

IP_API_FIELDS = (
    "status,message,country,countryCode,regionName,city,zip,lat,lon,timezone,"
    "isp,org,as,reverse,mobile,proxy,hosting,query"
)


def _ipwhois(ip: str, engine: Engine) -> bool:
    """HTTPS fallback when ip-api.com is unreachable."""

    response = fetch(
        f"https://ipwho.is/{quote(ip)}",
        timeout=engine.timeout,
        insecure=False,
    )
    payload = response.json()
    if response.status != 200 or not isinstance(payload, dict) or not payload.get("success"):
        return False

    connection = payload.get("connection") or {}
    detail = (
        f"{payload.get('city') or '?'}, {payload.get('region') or '?'}, "
        f"{payload.get('country') or '?'} | {connection.get('isp') or '?'} | "
        f"{connection.get('org') or '?'} | ASN {connection.get('asn') or '?'}"
    )
    engine.add(
        Finding(
            module="ip",
            target=ip,
            platform="ipwho.is",
            status=INFO,
            detail=detail[:400],
            extra={
                key: payload.get(key)
                for key in ("country", "city", "region", "type", "timezone")
            },
        )
    )

    lat, lon = payload.get("latitude"), payload.get("longitude")
    if lat is not None and lon is not None:
        engine.add(
            Finding(
                module="ip",
                target=ip,
                platform="geolocation",
                status=FOUND,
                url=f"https://www.google.com/maps?q={lat},{lon}",
                detail=f"{lat}, {lon}",
            )
        )
    return True


def _ip_api(ip: str, engine: Engine) -> None:
    response = fetch(
        f"http://ip-api.com/json/{quote(ip)}?fields={IP_API_FIELDS}",
        timeout=engine.timeout,
        insecure=False,
    )
    payload = response.json()
    if response.status != 200 or not isinstance(payload, dict) or payload.get("status") != "success":
        if _ipwhois(ip, engine):
            return
        engine.add(
            Finding(
                module="ip",
                target=ip,
                platform="ip-api",
                status=UNKNOWN,
                detail=f"lookup failed (HTTP {response.status})",
            )
        )
        return

    detail = (
        f"{payload.get('city') or '?'}, {payload.get('regionName') or '?'}, "
        f"{payload.get('country') or '?'} | {payload.get('isp') or '?'} | "
        f"{payload.get('org') or '?'} | {payload.get('as') or '?'}"
    )
    engine.add(
        Finding(
            module="ip",
            target=ip,
            platform="ip-api",
            status=INFO,
            detail=detail[:400],
            extra={key: payload.get(key) for key in ("country", "city", "isp", "org", "as", "timezone", "proxy", "hosting", "mobile")},
        )
    )

    lat, lon = payload.get("lat"), payload.get("lon")
    if lat is not None and lon is not None:
        engine.add(
            Finding(
                module="ip",
                target=ip,
                platform="geolocation",
                status=FOUND,
                url=f"https://www.google.com/maps?q={lat},{lon}",
                detail=f"{lat}, {lon}",
            )
        )


def _rdap(ip: str, engine: Engine) -> None:
    response = fetch(
        f"https://rdap.org/ip/{quote(ip)}",
        timeout=max(20.0, engine.timeout),
        insecure=False,
    )
    payload = response.json()
    if response.status != 200 or not isinstance(payload, dict):
        return

    details = {
        "name": payload.get("name"),
        "handle": payload.get("handle"),
        "country": payload.get("country"),
        "type": payload.get("type"),
        "range": (
            f"{payload.get('startAddress')} - {payload.get('endAddress')}"
            if payload.get("startAddress")
            else None
        ),
    }
    for entity in payload.get("entities", []) or []:
        if not isinstance(entity, dict):
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) > 1:
            for item in vcard[1]:
                if isinstance(item, list) and item and item[0] == "fn" and len(item) > 3:
                    details["org"] = item[3]
                    break
        if details.get("org"):
            break

    summary = " | ".join(f"{key}={value}" for key, value in details.items() if value)
    if summary:
        engine.add(
            Finding(
                module="ip",
                target=ip,
                platform="RDAP",
                status=INFO,
                detail=summary[:400],
                extra={key: value for key, value in details.items() if value},
            )
        )


def _reverse_dns(ip: str, engine: Engine) -> None:
    try:
        hostname, aliases, _ = socket.gethostbyaddr(ip)
    except (OSError, socket.herror):
        engine.add(
            Finding(
                module="ip",
                target=ip,
                platform="reverse DNS",
                status=NOT_FOUND,
                detail="no PTR record",
            )
        )
        return

    engine.add(
        Finding(
            module="ip",
            target=ip,
            platform="reverse DNS",
            status=FOUND,
            detail=hostname + (f" (aliases: {', '.join(aliases)})" if aliases else ""),
        )
    )


def scan_ip(value: str, engine: Engine) -> None:
    value = value.strip()
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        engine.add(
            Finding(
                module="ip",
                target=value,
                platform="validation",
                status=ERROR,
                detail="not a valid IPv4/IPv6 address",
            )
        )
        return

    ip = str(address)
    engine.add(
        Finding(
            module="ip",
            target=ip,
            platform="target",
            status=INFO,
            detail=f"version {address.version} | {'private' if address.is_private else 'public'}",
            extra={"version": address.version, "private": address.is_private},
        )
    )

    if address.is_private or address.is_loopback or address.is_reserved:
        engine.add(
            Finding(
                module="ip",
                target=ip,
                platform="scope",
                status=INFO,
                detail="non-routable address | external geolocation/ASN lookups skipped",
            )
        )
        _reverse_dns(ip, engine)
        return

    engine.map(
        lambda check: check(ip, engine),
        (_ip_api, _rdap, _reverse_dns),
    )
