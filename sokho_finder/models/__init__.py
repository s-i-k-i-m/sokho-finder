"""Shared data models for SOKHO Finder.

Every module (native or external-tool wrapper) converts its output into
``Finding`` objects, and every scan produces a ``ScanResult``.  Reports,
the SQLite history and the web dashboard all consume these two types, so
adding a new OSINT source only means producing ``Finding`` objects.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List

FOUND = "found"
INFO = "info"
BLOCKED = "blocked"
UNKNOWN = "unknown"
NOT_FOUND = "not_found"
ERROR = "error"

STATUS_ORDER = (FOUND, INFO, BLOCKED, UNKNOWN, NOT_FOUND, ERROR)

STATUS_LABELS = {
    FOUND: "found",
    INFO: "info",
    BLOCKED: "blocked",
    UNKNOWN: "unknown",
    NOT_FOUND: "not found",
    ERROR: "error",
}

CONFIDENCE_HIGH = "high"
CONFIDENCE_MEDIUM = "medium"
CONFIDENCE_LOW = "low"


@dataclass
class Finding:
    """A single observation about a target."""

    module: str
    target: str
    platform: str
    status: str
    url: str = ""
    detail: str = ""
    confidence: str = CONFIDENCE_HIGH
    extra: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "module": self.module,
            "target": self.target,
            "platform": self.platform,
            "status": self.status,
            "url": self.url,
            "detail": self.detail,
            "confidence": self.confidence,
            "extra": dict(self.extra),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Finding":
        return cls(
            module=str(data.get("module", "")),
            target=str(data.get("target", "")),
            platform=str(data.get("platform", "")),
            status=str(data.get("status", UNKNOWN)),
            url=str(data.get("url", "") or ""),
            detail=str(data.get("detail", "") or ""),
            confidence=str(data.get("confidence", CONFIDENCE_HIGH)),
            extra=dict(data.get("extra") or {}),
        )


@dataclass
class ScanResult:
    """Everything collected during one scan."""

    kind: str
    target: str
    findings: List[Finding] = field(default_factory=list)
    started: str = ""
    duration: float = 0.0
    meta: Dict[str, Any] = field(default_factory=dict)

    @property
    def counts(self) -> Dict[str, int]:
        counter = Counter(finding.status for finding in self.findings)
        return {status: counter.get(status, 0) for status in STATUS_ORDER}

    def found(self) -> List[Finding]:
        return [finding for finding in self.findings if finding.status == FOUND]

    def by_module(self) -> Dict[str, List[Finding]]:
        grouped: Dict[str, List[Finding]] = {}
        for finding in self.findings:
            grouped.setdefault(finding.module, []).append(finding)
        return grouped

    def to_dict(self) -> Dict[str, Any]:
        return {
            "application": "SOKHO Finder",
            "kind": self.kind,
            "target": self.target,
            "started": self.started,
            "duration_seconds": round(self.duration, 2),
            "meta": dict(self.meta),
            "counts": self.counts,
            "findings": [finding.to_dict() for finding in self.findings],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ScanResult":
        return cls(
            kind=str(data.get("kind", "")),
            target=str(data.get("target", "")),
            findings=[
                Finding.from_dict(item)
                for item in data.get("findings", [])
                if isinstance(item, dict)
            ],
            started=str(data.get("started", "")),
            duration=float(data.get("duration_seconds", 0.0) or 0.0),
            meta=dict(data.get("meta") or {}),
        )
