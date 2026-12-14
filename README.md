# SOKHO Finder

**Modular OSINT intelligence toolkit** for usernames, emails, domains, IP addresses,
phone numbers and local files — one command, one result model, one report format.

![version](https://img.shields.io/badge/version-0.3.0-blue)
![python](https://img.shields.io/badge/python-3.10%2B-3776AB)
![dependencies](https://img.shields.io/badge/runtime-typer%20%2B%20rich-informational)
![license](https://img.shields.io/badge/use-authorized%20targets%20only-red)

SOKHO Finder ships with a **native scanner** that works with zero external tools, and
it can orchestrate the classic OSINT CLIs when they are installed:

`Sherlock` · `Maigret` · `holehe` · `theHarvester` · `subfinder` · `phoneinfoga` · `exiftool`

Every module emits the same `Finding` object, so the console, the JSON/HTML reports,
the SQLite history and the local web dashboard always agree.

> فارسی: [README.fa.md](README.fa.md)

---

## Contents

- [Features](#features)
- [Install](#install)
- [Quick start](#quick-start)
- [Command reference](#command-reference)
- [Reading the results](#reading-the-results)
- [Reports and history](#reports-and-history)
- [Web dashboard](#web-dashboard)
- [How the native scanner works](#how-the-native-scanner-works)
- [Project layout](#project-layout)
- [Extending](#extending)
- [Troubleshooting](#troubleshooting)
- [Tests](#tests)
- [Legal notice](#legal-notice)

---

## Features

| Module | What it does | Optional external tool |
| ------ | ------------ | ---------------------- |
| `username` | Probes **53 sites** concurrently, detects soft-404 pages, filters by category | — |
| `username -x sherlock` | Deep username hunt across 400+ networks | `sherlock` |
| `username -x maigret` | Username reconnaissance with extra metadata | `maigret` |
| `email` | Gravatar profile/avatar, Keybase, EmailRep, MX + DMARC records | `holehe` |
| `domain` | DNS (A/AAAA/NS/MX/TXT/DMARC), RDAP + WHOIS, HTTP fingerprint, robots/security.txt, CT subdomains | `theHarvester`, `subfinder` |
| `ip` | Geolocation, ASN/org, RDAP, reverse DNS (ip-api, with ipwho.is fallback) | — |
| `phone` | E.164 normalization, country, carrier/timezone (with `phonenumbers`), footprint links | `phoneinfoga` |
| `file` | SHA-256/MD5, real file type via magic bytes, Shannon entropy | `exiftool` |
| `dorks` | 17 ready-made search links (Google, GitHub, Shodan, Wayback, …) | — |

Site database breakdown: `social` 15, `code` 14, `media` 8, `writing` 7, `creative` 5,
`gaming` 4. Six anti-bot sites are marked low-confidence and only probed with
`--all-sites`.

Outputs: live console results, **JSON + HTML reports**, **SQLite history**, and a
**local web dashboard**.

---

## Install

### Windows (PowerShell)

```powershell
cd SOKHO-FINDER
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
```

If PowerShell refuses to run the activation script:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

You can also skip activation and always call the executable directly:

```powershell
.\.venv\Scripts\sokho.exe --help
```

### Linux / macOS

```bash
cd SOKHO-FINDER
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

### Optional extras

```bash
python -m pip install phonenumbers     # carrier / timezone / line type
sokho install holehe                   # email registration checks
sokho install sherlock maigret         # username engines
```

The native engine only needs `typer` and `rich`. HTTP, DNS and reporting use the
standard library, so the toolkit still works on a bare Python 3.10+ install.

---

## Quick start

```bash
sokho dashboard                                   # banner + module/tool status
sokho username scan torvalds                      # native engine (fast)
sokho username scan torvalds -x sherlock,maigret  # + external engines
sokho username scan torvalds -c code --verbose    # only code sites, show misses
sokho email someone@example.com -x holehe
sokho domain example.com
sokho domain example.com -x theharvester,subfinder
sokho ip 8.8.8.8
sokho phone +14155552671
sokho file .\photo.jpg
sokho dorks torvalds
sokho scan example.com --dorks                    # auto-detect + dorks
sokho serve                                       # http://127.0.0.1:8765
```

Real output of a native scan:

```text
SOKHO | username scan | torvalds
native engine | probing 3 sites with 24 workers...
  [+] PyPI                 https://pypi.org/user/torvalds/
  [+] GitLab               https://gitlab.com/torvalds
  [+] GitHub               https://github.com/torvalds
native engine done | 3 profile(s) found

Summary  3 found | 0 info | 0 blocked | 0 not found | 0 error  (1.3s)
Status         Platform     Detail       Link
found          PyPI         HTTP 200     https://pypi.org/user/torvalds/
found          GitLab       HTTP 200     https://gitlab.com/torvalds
found          GitHub       HTTP 200     https://github.com/torvalds

JSON  -> reports\torvalds\torvalds_report.json
HTML  -> reports\torvalds\torvalds_report.html
```

Legacy 0.2 commands still work:

```bash
sokho username sherlock torvalds
sokho username maigret torvalds
sokho username both torvalds
sokho modules status
sokho history
sokho report torvalds
```

---

## Command reference

| Command | Purpose |
| ------- | ------- |
| `sokho dashboard` | Banner, module status, external tool status |
| `sokho username scan <username>` | Native username scanner (+ optional external engines) |
| `sokho email <address>` | Email footprint and domain mail records |
| `sokho domain <domain>` | DNS, RDAP/WHOIS, HTTP fingerprint, CT subdomains |
| `sokho ip <ip>` | Geolocation, ASN/org, RDAP, reverse DNS |
| `sokho phone <number>` | E.164 normalization, country, footprint links |
| `sokho file <path>` | Hashes, real file type, entropy, EXIF |
| `sokho dorks <target>` | Ready-made search-engine dorks |
| `sokho scan <target>` | Auto-detect the kind and run everything relevant |
| `sokho tools` | Which external tools are installed |
| `sokho install <tool…>` | Install external tools (`--yes` for pip tools) |
| `sokho history` | Recent scans from SQLite |
| `sokho report <target>` | Where the JSON/HTML reports live |
| `sokho modules status\|enable\|disable` | Toggle modules in `config/modules.json` |
| `sokho serve` | Local web dashboard |
| `sokho version` / `sokho --version` | Print the version |

### `sokho username scan <username>`

| Option | Meaning |
| ------ | ------- |
| `-c, --category` | Filter sites (`code`, `social`, `creative`, `media`, `writing`, `gaming`) |
| `--only` / `--exclude` | Comma-separated site names |
| `--all-sites` | Also probe sites flagged as anti-bot/unreliable |
| `-x, --external` | `sherlock`, `maigret`, or `all` |
| `-t, --timeout` | Per-request timeout (default 10s) |
| `-w, --workers` | Concurrent workers (default 24) |
| `-v, --verbose` | Show every check, including misses and errors |
| `--json`, `--html` | Custom report paths |
| `--no-report` | Skip writing reports |
| `--open` | Open the HTML report when done |

### `sokho email <address>`
Gravatar profile + avatar, Keybase lookup, EmailRep reputation, email-domain
DNS/MX/DMARC, HIBP link, and optional `holehe`.

### `sokho domain <domain>`
`--no-subdomains` skips the crt.sh certificate-transparency query.
`-x theharvester,subfinder` adds external collection.

### `sokho ip <ip>` / `sokho phone <number>` / `sokho file <path>`
Self-contained native checks; `file` runs `exiftool` automatically if installed.

### `sokho scan <target>`
Auto-detects the target kind (`--kind` to override) and runs every relevant module.
`--dorks` appends search-engine links.

### `sokho tools` / `sokho install <tool…>`
Shows which external tools are installed and how to install the rest. Pip tools are
installed automatically with `--yes`; Go/winget tools print the exact command.

---

## Reading the results

| Status | Meaning | Action |
| ------ | ------- | ------ |
| `found` | Profile/page exists (HTTP 200/201/202, no soft-404 marker) | Open the link |
| `info` | Context, not a hit (DNS records, country, links) | Read the detail |
| `not_found` | Confirmed absence (404/410 or "no such user" marker) | Ignore |
| `blocked` | 401/403/429/451 — anti-bot or login wall | Retry with `-x sherlock` |
| `unknown` | Unexpected status (redirect, 5xx) | Check manually |
| `error` | Connection/TLS/DNS failure | Network problem, not a negative result |

A `blocked` or `error` line never means "the account does not exist".

---

## Reports and history

Every scan writes:

```text
reports/<target>/<target>_report.json      # username scans
reports/<target>/<target>_report.html
reports/<kind>/<target>/...                # email, domain, ip, phone, file
```

The JSON payload is stable and easy to post-process:

```json
{
  "application": "SOKHO Finder",
  "kind": "username",
  "target": "torvalds",
  "counts": {"found": 5, "info": 0, "blocked": 4, "unknown": 0, "not_found": 30, "error": 0},
  "findings": [
    {
      "module": "username",
      "platform": "GitHub",
      "status": "found",
      "url": "https://github.com/torvalds",
      "detail": "HTTP 200",
      "confidence": "high",
      "extra": {"http_status": 200, "category": "code"}
    }
  ]
}
```

Scan summaries are stored in `database/sokho_history.db` and shown by `sokho history`.
The HTML report is a single self-contained file — open it with `--open` or double-click.

---

## Web dashboard

```bash
sokho serve                 # http://127.0.0.1:8765
sokho serve --port 9000     # custom port
```

The dashboard is a stdlib `http.server` app: enter a target, pick a kind (or leave it
on auto), and the browser shows the same findings as the CLI. It binds to localhost
only. External tools are CLI-only.

---

## How the native scanner works

Each site entry in `sokho_finder/data/sites.json` defines a URL template, a category,
and a status policy:

```json
{
  "name": "GitHub",
  "url": "https://github.com/{username}",
  "category": "code",
  "reliable": true,
  "error_text": ["Not Found"]
}
```

- `{username}` and `{username_lower}` are URL-encoded before the request.
- HTTP 200/201/202 without a soft-404 marker → `found`.
- 404/410 or a matching `error_text` marker → `not_found`.
- 401/403/429/451 → `blocked`.
- Connection/TLS/DNS failure → `error` (never a false negative).

Popular networks with hard anti-bot walls (Instagram, TikTok, X, Facebook, LinkedIn)
are intentionally absent from the native list — use `-x sherlock` / `-x maigret`.

DNS lookups use the operating-system resolver first (works behind restrictive
networks) and fall back to Google/Cloudflare DNS-over-HTTPS.

---

## Project layout

```text
sokho_finder/
├── cli.py                 # Typer commands
├── web.py                 # local dashboard (stdlib HTTP server)
├── main.py                # `sokho` entry point
├── models/__init__.py     # Finding + ScanResult
├── core/
│   ├── engine.py          # concurrent runner, live output, result builder
│   ├── scan.py            # target detection + dispatch
│   ├── http.py            # stdlib HTTP client (status 0 on failure)
│   ├── tools.py           # external tool registry + executable resolver
│   ├── reporter.py        # JSON/HTML reports
│   └── module_manager.py  # config/modules.json
├── modules/
│   ├── username.py        # native scanner + legacy wrappers
│   ├── external.py        # Sherlock/Maigret/holehe/… adapters + parsers
│   ├── email.py
│   ├── domain.py
│   ├── ip.py
│   ├── phone.py
│   ├── files.py
│   └── dorks.py
└── data/sites.json        # native site database
```

---

## Extending

**Add a site** to the native scanner: append an entry to
`sokho_finder/data/sites.json`. No code change, no reinstall.

**Add a module**: produce `Finding` objects and call `engine.add()`; the CLI, reports
and history pick it up automatically.

**Add an external tool**: one entry in `core/tools.py` (name, targets, install
command) plus a parser in `modules/external.py`.

---

## Troubleshooting

| Symptom | Cause | Fix |
| ------- | ----- | --- |
| Many `error` / `blocked` lines | Network or anti-bot blocking | Normal; those are not negatives. Retry with `-t 15` or `-x sherlock` |
| `sherlock` prints `Problem while attempting to access data file URL` | Sherlock must download its site list on first run | Needs internet access once; native engine still works |
| `No module named sokho_finder` | Package not installed in the active venv | `python -m pip install -e .` |
| `sokho` is not recognized | Venv not activated | Use `.\.venv\Scripts\sokho.exe` or activate the venv |
| `Activate.ps1 cannot be loaded` | Execution policy | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` |
| `database ... no such column: kind` | Old 0.2 database | Migration is automatic; delete `database/sokho_history.db` to start fresh |
| Empty phone carrier data | `phonenumbers` not installed | `python -m pip install phonenumbers` |

---

## Tests

```bash
python -m unittest discover -s tests -v
```

The suite covers URL building, status classification, target detection, phone
normalization, external-tool parsers and HTML escaping (no network required).

---

## Legal notice

SOKHO Finder collects **publicly available** information. Use it only on targets you
own or have explicit permission to investigate. Do not use it for harassment,
stalking, doxxing or any activity that violates local law or a service's terms.
The authors take no responsibility for misuse.
