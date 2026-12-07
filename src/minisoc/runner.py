"""Runs port scans on worker threads and turns newly opened ports into alerts."""

import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import dataclass
from typing import Protocol
lazy from collections.abc import Callable
lazy from concurrent.futures import Future

from minisoc.detection import AlertService
from minisoc.storage import AlertStore, NewAlert, ScanStatus, ScanStore, Severity, TargetStore, connect
from minisoc.validation import parse_ports
lazy from minisoc.notify import Notifier
lazy from minisoc.storage import Scan

INTERRUPTED = "interrupted: the server stopped before the scan finished"

logger = logging.getLogger(__name__)


class Scanner(Protocol):
    def allowed_address(self, host: str) -> str: ...
    def scan(self, address: str, ports: list[int]) -> dict[int, str]: ...


@dataclass(frozen=True)
class ScanDiff:
    """Ports opened and closed since the previous finished scan of the same target."""

    previous_scan: int
    opened: list[int]
    closed: list[int]

    @classmethod
    def of(cls, scans: ScanStore, scan: Scan) -> ScanDiff | None:
        previous = scans.previous_done(scan) if scan.status == ScanStatus.DONE else None
        if previous is None:
            return None
        before = {item.port for item in scans.open_ports(previous.id)}
        after = {item.port for item in scans.open_ports(scan.id)}
        return cls(previous.id, sorted(after - before), sorted(before - after))


class ScanRunner:
    def __init__(  # noqa: PLR0913 - every dependency is passed in, nothing is read from globals
        self,
        database: str,
        scanner: Scanner,
        notifier: Notifier,
        *,
        synchronous: bool = False,
        workers: int = 2,
        queue_size: int = 20,
    ) -> None:
        self.database = database
        self.scanner = scanner
        self.notifier = notifier
        self.synchronous = synchronous
        self.executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="scan")
        # Scans waiting or running; beyond this new scans are refused instead of piling up in memory.
        self.slots = threading.BoundedSemaphore(queue_size)

    def submit(self, scan_id: int) -> bool:
        """Start the scan; False when the queue is full and the scan was not started."""
        if self.synchronous:
            self.run(scan_id)
            return True
        if not self.slots.acquire(blocking=False):
            return False
        self.executor.submit(self.run, scan_id).add_done_callback(self.finished(scan_id))
        return True

    def finished(self, scan_id: int) -> Callable[[Future[None]], None]:
        def callback(future: Future[None]) -> None:
            self.slots.release()
            if not future.cancelled() and (error := future.exception()) is not None:
                logger.error("Scan %s crashed", scan_id, exc_info=error)

        return callback

    def fail_unfinished(self) -> int:
        """Mark scans left queued or running by a previous process failed, so they do not stay queued forever."""
        with closing(connect(self.database)) as connection:
            return ScanStore(connection).fail_unfinished(INTERRUPTED)

    def shutdown(self) -> None:
        self.executor.shutdown(wait=True)

    def run(self, scan_id: int) -> None:
        with closing(connect(self.database)) as connection:
            scans = ScanStore(connection)
            scan = scans.get(scan_id)
            target = TargetStore(connection).get(scan.target_id) if scan else None
            if scan is None or target is None:
                return
            scans.mark_running(scan_id)
            try:
                address = self.scanner.allowed_address(target.host)
                open_ports = self.scanner.scan(address, parse_ports(target.ports))
            except Exception as error:
                # A failed scan is recorded on the scan itself instead of crashing the worker thread.
                logger.exception("Scan %s failed", scan_id)
                scans.fail(scan_id, str(error))
                return
            scans.finish(scan_id, open_ports)

            done = scans.get(scan_id)
            diff = ScanDiff.of(scans, done) if done else None
            if diff and diff.opened:
                ports = ", ".join(map(str, diff.opened))
                message = f"New open ports on {target.name} ({target.host}): {ports}"
                alert = NewAlert("new-open-port", Severity.MEDIUM, target.host, message)
                AlertService(AlertStore(connection), self.notifier).raise_alert(alert)
