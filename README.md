# Sokho Finder v2.0

Unified, multi-vector **Open-Source Intelligence (OSINT)** platform with automatic pivot discovery, entity correlation, and interactive reporting (Terminal / JSON / Markdown / HTML Graph Dashboard).

## Features

- **Username OSINT (`sokho username`)**: Integrates Sherlock with concurrent metadata enrichment from **GitHub** (including public commit author emails), **GitLab**, **Reddit**, **HackerNews**, **Dev.to**, **Keybase**, and **Telegram**.
- **Email OSINT (`sokho email`)**: Validates syntax, detects disposable/free providers, queries **MX / SPF / DMARC** via DNS-over-HTTPS, fetches **Gravatar** & **GitHub** profiles, and optionally checks breaches via `HIBP_API_KEY` or `h8mail`.
- **Phone OSINT (`sokho phone`)**: Telecom lookup (carrier, region, line type, E.164, timezones) with `phonenumbers` + built-in fallback table, direct messaging links, and optional `ignorant` check.
- **Domain Recon (`sokho domain`)**: Concurrent **DNS (DoH)**, Email Security grading (`A`–`F`), **RDAP/WHOIS**, **Wayback Machine**, Certificate Transparency subdomains (`crt.sh`) + `subfinder`, and active **SSL/TLS + HTTP tech/security header inspection** (`--active`).
- **IP & Network Recon (`sokho ip`)**: Geolocation, ASN/ISP, proxy/hosting detection, Reverse DNS, RDAP, and optional common port + banner probing (`--ports`).
- **Metadata & EXIF (`sokho meta`)**: Computes MD5/SHA1/SHA256 hashes and extracts EXIF tags + GPS coordinates with Google Maps links.
- **OSINT Dorks (`sokho dorks`)**: Auto-detects target type and builds ready-to-run Google, GitHub, Shodan, and Censys dorks.
- **Multi-Vector Scan & Correlation (`sokho scan` / `sokho interactive`)**: Runs modules concurrently, performs 1-hop `--auto-pivot`, builds an entity relationship graph with an Exposure Score (`0–100`), and exports **JSON + Markdown + interactive HTML**.

## Installation & Testing

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

## Quick Examples

```powershell
sokho scan --user octocat --domain example.com --active --format all -o reports/dossier
sokho dorks example.com
sokho interactive
```
