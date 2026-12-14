"""Local file OSINT: hashes, real file type and entropy.

EXIF/metadata extraction is delegated to ``exiftool`` when available
(see ``modules.external``).
"""
from __future__ import annotations

import hashlib
import math
import mimetypes
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, List, Tuple

from ..core.engine import Engine
from ..models import ERROR, FOUND, INFO, Finding

MAGIC_SIGNATURES: List[Tuple[bytes, str]] = [
    (b"\xff\xd8\xff", "JPEG image"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"GIF87a", "GIF image"),
    (b"GIF89a", "GIF image"),
    (b"%PDF-", "PDF document"),
    (b"PK\x03\x04", "ZIP container (Office / JAR / APK / docx)"),
    (b"\x7fELF", "ELF executable"),
    (b"MZ", "Windows PE executable"),
    (b"RIFF", "RIFF container (WAV / AVI / WebP)"),
    (b"ID3", "MP3 audio"),
    (b"\x1f\x8b", "gzip archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"OggS", "OGG media"),
    (b"fLaC", "FLAC audio"),
    (b"\x00\x00\x00\x18ftyp", "MP4 / MOV video"),
    (b"SQLite format 3\x00", "SQLite database"),
]

HASH_CHUNK = 1024 * 1024


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )


def _hashes(path: Path) -> Tuple[str, str]:
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(HASH_CHUNK), b""):
            sha256.update(chunk)
            md5.update(chunk)
    return sha256.hexdigest(), md5.hexdigest()


def _detect_type(header: bytes) -> str:
    for signature, label in MAGIC_SIGNATURES:
        if header.startswith(signature):
            return label
    if header[:1] and all(32 <= byte < 127 or byte in (9, 10, 13) for byte in header[:256]):
        return "plain text / markup"
    return "unknown binary"


def _read_header(path: Path, size: int = 512) -> bytes:
    with path.open("rb") as handle:
        return handle.read(size)


def _entropy_sample(path: Path, limit: int = 1024 * 1024) -> float:
    with path.open("rb") as handle:
        return shannon_entropy(handle.read(limit))


def scan_file(value: str, engine: Engine) -> None:
    path = Path(value).expanduser()

    if not path.exists():
        engine.add(
            Finding(
                module="file",
                target=str(path),
                platform="validation",
                status=ERROR,
                detail="file does not exist",
            )
        )
        return
    if not path.is_file():
        engine.add(
            Finding(
                module="file",
                target=str(path),
                platform="validation",
                status=ERROR,
                detail="path is not a regular file",
            )
        )
        return

    stat = path.stat()
    sha256, md5 = _hashes(path)
    header = _read_header(path)
    detected = _detect_type(header)
    guessed, _ = mimetypes.guess_type(path.name)
    entropy = _entropy_sample(path)

    modified = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(timespec="seconds")

    engine.add(
        Finding(
            module="file",
            target=str(path),
            platform="file",
            status=INFO,
            detail=f"{path.name} | {stat.st_size:,} bytes | modified {modified}",
            extra={
                "path": str(path.resolve()),
                "size": stat.st_size,
                "modified": modified,
                "mime_guess": guessed or "",
            },
        )
    )
    engine.add(
        Finding(
            module="file",
            target=str(path),
            platform="SHA-256",
            status=FOUND,
            detail=sha256,
            extra={"sha256": sha256},
        )
    )
    engine.add(
        Finding(
            module="file",
            target=str(path),
            platform="MD5",
            status=INFO,
            detail=md5,
            extra={"md5": md5},
        )
    )
    engine.add(
        Finding(
            module="file",
            target=str(path),
            platform="file type",
            status=INFO,
            detail=f"detected: {detected} | extension guess: {guessed or 'unknown'}",
            extra={"detected": detected, "mime_guess": guessed or ""},
        )
    )
    engine.add(
        Finding(
            module="file",
            target=str(path),
            platform="entropy",
            status=INFO,
            detail=f"{entropy:.2f} bits/byte (first 1 MiB) | "
            + ("likely packed/encrypted" if entropy > 7.5 else "likely normal data"),
            extra={"entropy": round(entropy, 3)},
        )
    )
