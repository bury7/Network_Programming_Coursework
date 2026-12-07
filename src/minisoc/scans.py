"""Runs port scans in the background and turns new open ports into alerts."""

import logging
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

lazy from flask import Flask

from minisoc import scanner
from minisoc.detection import raise_alert
from minisoc.storage import Row, ScanStore, TargetStore, connect

logger = logging.getLogger(__name__)


class ScanRunner:
    def __init__(self, app: Flask) -> None:
        settings = app.extensions["settings"]
        self.database = settings.database
        self.timeout = settings.scan_timeout
        self.networks = scanner.parse_networks(settings.allowed_scan_networks)
        self.synchronous = settings.scan_sync
        self.notifier = app.extensions["notifier"]
        self.executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="scan")

    def submit(self, scan_id: int) -> None:
        if self.synchronous:
            self.run(scan_id)
        else:
            self.executor.submit(self.run, scan_id)

    def run(self, scan_id: int) -> None:
        with closing(connect(self.database)) as connection:
            scans = ScanStore(connection)
            scan = scans.get(scan_id)
            target = TargetStore(connection).get(scan["target_id"]) if scan else None
            if scan is None or target is None:
                return
            scans.mark_running(scan_id)
            try:
                address = scanner.allowed_address(target["host"], self.networks)
                open_ports = scanner.scan(address, scanner.parse_ports(target["ports"]), self.timeout)
            except Exception as error:
                # A failed scan is recorded on the scan itself instead of crashing the worker thread.
                logger.exception("Scan %s failed", scan_id)
                scans.fail(scan_id, str(error))
                return
            scans.finish(scan_id, open_ports)

            previous = scans.previous_done(target["id"], scan_id)
            new_ports = sorted(set(open_ports) - set(scans.open_ports(previous))) if previous else []
            if new_ports:
                message = f"New open ports on {target['name']} ({target['host']}): {', '.join(map(str, new_ports))}"
                raise_alert(connection, self.notifier, ("new-open-port", "medium", target["host"], message))


def diff(scans: ScanStore, scan: Row) -> Row | None:
    """Ports opened and closed since the previous finished scan of the same target."""
    previous = scans.previous_done(scan["target_id"], scan["id"])
    if previous is None or scan["status"] != "done":
        return None
    before, after = set(scans.open_ports(previous)), set(scans.open_ports(scan["id"]))
    return {"previous_scan": previous, "opened": sorted(after - before), "closed": sorted(before - after)}
