"""IP & Network OSINT module: geolocation, ASN, RDAP, reverse DNS, and optional port probing."""

from __future__ import annotations

import concurrent.futures
import ipaddress
import socket
from typing import Any

from sokho.utils import fetch_json

COMMON_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}


def _probe_port(ip: str, port: int, timeout: float = 1.2) -> dict[str, Any] | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((ip, port)) == 0:
                banner = ""
                try:
                    if port in (80, 8080):
                        sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                    banner = sock.recv(128).decode("utf-8", errors="ignore").strip().splitlines()[0]
                except Exception:
                    banner = ""
                return {
                    "port": port,
                    "service": COMMON_PORTS.get(port, "unknown"),
                    "banner": banner[:80],
                }
    except Exception:
        return None
    return None


def run_ip_recon(target: str, scan_ports: bool = False) -> dict[str, Any]:
    """Gather geolocation, ASN, RDAP, reverse DNS, and optional open ports for an IP or host."""
    clean_target = target.strip()
    resolved_ip = clean_target
    try:
        ipaddress.ip_address(clean_target)
    except ValueError:
        try:
            resolved_ip = socket.gethostbyname(clean_target)
        except socket.gaierror as exc:
            return {"target": clean_target, "valid": False, "warning": f"IP resolution failed: {exc}"}

    ip_obj = ipaddress.ip_address(resolved_ip)
    reverse_dns = "-"
    try:
        reverse_dns = socket.gethostbyaddr(resolved_ip)[0]
    except Exception:
        pass

    geo_data, _ = fetch_json(
        f"http://ip-api.com/json/{resolved_ip}",
        params={
            "fields": "status,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,proxy,hosting,query"
        },
        timeout=8,
    )

    geo: dict[str, Any] = {}
    if isinstance(geo_data, dict) and geo_data.get("status") == "success":
        geo = {
            "country": geo_data.get("country"),
            "country_code": geo_data.get("countryCode"),
            "region": geo_data.get("regionName"),
            "city": geo_data.get("city"),
            "lat": geo_data.get("lat"),
            "lon": geo_data.get("lon"),
            "timezone": geo_data.get("timezone"),
            "isp": geo_data.get("isp"),
            "org": geo_data.get("org"),
            "asn": geo_data.get("as"),
            "is_proxy_or_vpn": geo_data.get("proxy"),
            "is_hosting_or_dc": geo_data.get("hosting"),
        }

    rdap_data, _ = fetch_json(f"https://rdap.org/ip/{resolved_ip}", timeout=8)
    rdap_info: dict[str, Any] = {}
    if isinstance(rdap_data, dict):
        rdap_info = {
            "network_name": rdap_data.get("name"),
            "handle": rdap_data.get("handle"),
            "cidr": f"{rdap_data.get('startAddress', '')} - {rdap_data.get('endAddress', '')}",
            "country": rdap_data.get("country"),
        }

    open_ports: list[dict[str, Any]] = []
    if scan_ports and ip_obj.version == 4 and not ip_obj.is_private:
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(COMMON_PORTS)) as pool:
            futs = [pool.submit(_probe_port, resolved_ip, port) for port in COMMON_PORTS]
            for fut in concurrent.futures.as_completed(futs):
                res = fut.result()
                if res:
                    open_ports.append(res)
        open_ports.sort(key=lambda x: x["port"])

    return {
        "target": clean_target,
        "ip": resolved_ip,
        "valid": True,
        "version": f"IPv{ip_obj.version}",
        "is_private": ip_obj.is_private,
        "reverse_dns": reverse_dns,
        "geo": geo,
        "rdap": rdap_info,
        "open_ports": open_ports,
    }
