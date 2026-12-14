"""Scan engine: collects findings, prints them live and builds results."""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Callable, Dict, Iterable, List, Optional, TypeVar

from rich.console import Console
from rich.markup import escape

from ..models import ERROR, FOUND, INFO, Finding, ScanResult

T = TypeVar("T")
R = TypeVar("R")


class Engine:
    """Holds scan configuration and the findings collected so far."""

    def __init__(
        self,
        timeout: float = 10.0,
        workers: int = 24,
        quiet: bool = False,
        verbose: bool = False,
        insecure: bool = True,
        console: Optional[Console] = None,
    ) -> None:
        self.timeout = float(timeout)
        self.workers = max(1, int(workers))
        self.quiet = quiet
        self.verbose = verbose
        self.insecure = insecure
        self.console = console or Console()
        self.findings: List[Finding] = []
        self._lock = threading.Lock()
        self._started = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self._clock = time.perf_counter()

    # ------------------------------------------------------------------ output
    def log(self, message: str) -> None:
        if not self.quiet:
            self.console.print(message)

    def add(self, finding: Finding) -> None:
        with self._lock:
            self.findings.append(finding)
            if self.quiet:
                return
            if finding.status == FOUND:
                self.console.print(
                    f"  [green]\\[+][/green] {escape(finding.platform):<20} "
                    f"[cyan]{escape(finding.url)}[/cyan]"
                )
            elif finding.status == INFO and self.verbose:
                self.console.print(
                    f"  [blue]\\[*][/blue] {escape(finding.platform):<20} "
                    f"{escape(finding.detail or finding.url)}"
                )
            elif finding.status == ERROR and self.verbose:
                self.console.print(
                    f"  [yellow]\\[!][/yellow] {escape(finding.platform):<20} "
                    f"{escape(finding.detail)}"
                )

    def add_all(self, findings: Iterable[Finding]) -> None:
        for finding in findings:
            self.add(finding)

    # ------------------------------------------------------------------ helpers
    def map(self, func: Callable[[T], R], items: Iterable[T]) -> List[R]:
        """Run ``func`` over ``items`` concurrently, preserving no order."""

        items = list(items)
        if not items:
            return []

        results: List[R] = []
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            futures = [pool.submit(func, item) for item in items]
            for future in as_completed(futures):
                try:
                    results.append(future.result())
                except Exception as exc:  # pragma: no cover - defensive
                    if self.verbose:
                        self.log(f"  [yellow]worker error: {escape(str(exc))}[/yellow]")
        return results

    # ------------------------------------------------------------------ result
    def finish(
        self, kind: str, target: str, meta: Optional[Dict[str, object]] = None
    ) -> ScanResult:
        return ScanResult(
            kind=kind,
            target=target,
            findings=list(self.findings),
            started=self._started,
            duration=time.perf_counter() - self._clock,
            meta=dict(meta or {}),
        )
