"""Small stdlib-only HTTP helper used by every native module.

Using ``urllib`` keeps the native scanner dependency-free: the toolkit
still works if ``requests``/``httpx`` are not installed.  Responses are
never raised as exceptions; callers get ``status == 0`` plus ``error``.
"""
from __future__ import annotations

import gzip
import json
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)

DEFAULT_HEADERS = {
    "User-Agent": DEFAULT_UA,
    "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.8",
    "Accept-Encoding": "identity",
    "Connection": "close",
}


@dataclass
class Response:
    url: str
    status: int = 0
    headers: Dict[str, str] = field(default_factory=dict)
    text: str = ""
    error: str = ""
    elapsed: float = 0.0

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def json(self) -> Optional[Any]:
        try:
            return json.loads(self.text)
        except (ValueError, TypeError):
            return None


def _ssl_context(insecure: bool) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if insecure:
        # OSINT targets often have expired / mismatched certificates.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _decode(raw: bytes, headers: Dict[str, str]) -> str:
    encoding = "utf-8"
    content_type = headers.get("content-type", "")
    if "charset=" in content_type:
        candidate = content_type.split("charset=", 1)[1].split(";", 1)[0].strip().strip('"')
        if candidate:
            encoding = candidate
    try:
        return raw.decode(encoding, errors="replace")
    except LookupError:
        return raw.decode("utf-8", errors="replace")


def _decompress(raw: bytes, headers: Dict[str, str]) -> bytes:
    encoding = headers.get("content-encoding", "").lower()
    try:
        if "gzip" in encoding:
            return gzip.decompress(raw)
        if "deflate" in encoding:
            return zlib.decompress(raw)
    except (OSError, zlib.error):
        return raw
    return raw


def fetch(
    url: str,
    *,
    timeout: float = 10.0,
    insecure: bool = True,
    headers: Optional[Dict[str, str]] = None,
    method: Optional[str] = None,
    data: Optional[bytes] = None,
    max_bytes: int = 2_000_000,
) -> Response:
    """Perform one HTTP request and return a :class:`Response`."""

    merged = dict(DEFAULT_HEADERS)
    if headers:
        merged.update({key: value for key, value in headers.items() if value is not None})

    request = urllib.request.Request(
        url,
        data=data,
        headers=merged,
        method=method or ("POST" if data is not None else "GET"),
    )

    started = time.perf_counter()
    try:
        with urllib.request.urlopen(
            request, timeout=timeout, context=_ssl_context(insecure)
        ) as response:
            raw = response.read(max_bytes)
            response_headers = {k.lower(): v for k, v in response.headers.items()}
            raw = _decompress(raw, response_headers)
            return Response(
                url=response.geturl(),
                status=getattr(response, "status", 200),
                headers=response_headers,
                text=_decode(raw, response_headers),
                elapsed=time.perf_counter() - started,
            )
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(max_bytes)
        except Exception:  # pragma: no cover - defensive
            raw = b""
        response_headers = {k.lower(): v for k, v in (exc.headers or {}).items()}
        raw = _decompress(raw, response_headers)
        return Response(
            url=getattr(exc, "url", url),
            status=int(exc.code),
            headers=response_headers,
            text=_decode(raw, response_headers),
            error=str(exc.reason or exc),
            elapsed=time.perf_counter() - started,
        )
    except (urllib.error.URLError, socket.timeout, ssl.SSLError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", None) or exc
        return Response(
            url=url,
            status=0,
            error=str(reason),
            elapsed=time.perf_counter() - started,
        )


def quote(value: str) -> str:
    """URL-quote a path/query component without touching ``+`` semantics."""
    return urllib.parse.quote(value, safe="")
