import threading
from contextlib import closing
lazy from collections.abc import Iterator
lazy from pathlib import Path

import pytest

from minisoc.runner import INTERRUPTED, ScanDiff, ScanRunner
from minisoc.scanner import ScanNotAllowedError
from minisoc.storage import NewTarget, ScanStore, TargetStore, connect, init_db
from tests.conftest import RecordingNotifier


class FakeScanner:
    """Answers with fixed open ports, optionally waiting for a signal first, without touching the network."""

    def __init__(self, open_ports: dict[int, str] | None = None, *, allowed: bool = True) -> None:
        self.open_ports = open_ports or {}
        self.allowed = allowed
        self.release = threading.Event()
        self.release.set()

    def allowed_address(self, host: str) -> str:
        if not self.allowed:
            msg = f"{host} is outside the allowed networks"
            raise ScanNotAllowedError(msg)
        return host

    def scan(self, _address: str, _ports: list[int]) -> dict[int, str]:
        self.release.wait(5)
        return self.open_ports


@pytest.fixture
def database(tmp_path: Path) -> str:
    path = str(tmp_path / "db.sqlite")
    init_db(path)
    return path


@pytest.fixture
def scans(database: str) -> Iterator[ScanStore]:
    with closing(connect(database)) as connection:
        yield ScanStore(connection)


def new_scan(database: str, ports: str = "22,80") -> int:
    with closing(connect(database)) as connection:
        target = TargetStore(connection).add(NewTarget("lab", "127.0.0.1", ports), "admin")
        return ScanStore(connection).create(target.id, "admin").id


def test_new_open_ports_raise_an_alert_from_the_second_scan_on(database: str, scans: ScanStore) -> None:
    notifier = RecordingNotifier()
    first = new_scan(database)
    ScanRunner(database, FakeScanner({22: "SSH"}), notifier, synchronous=True).submit(first)
    assert notifier.alerts == []  # nothing to compare the first scan with

    with closing(connect(database)) as connection:
        second = ScanStore(connection).create(1, "admin").id
    ScanRunner(database, FakeScanner({22: "SSH", 80: ""}), notifier, synchronous=True).submit(second)
    done = scans.get(second)
    assert done is not None
    assert ScanDiff.of(scans, done) == ScanDiff(previous_scan=first, opened=[80], closed=[])
    assert [(alert.rule, alert.message) for alert in notifier.alerts] == [
        ("new-open-port", "New open ports on lab (127.0.0.1): 80")
    ]


def test_a_refused_target_fails_the_scan(database: str, scans: ScanStore) -> None:
    scan_id = new_scan(database)
    ScanRunner(database, FakeScanner(allowed=False), RecordingNotifier(), synchronous=True).run(scan_id)
    scan = scans.get(scan_id)
    assert scan is not None
    assert (scan.status, scan.error) == ("failed", "127.0.0.1 is outside the allowed networks")


def test_missing_scans_are_ignored(database: str) -> None:
    ScanRunner(database, FakeScanner(), RecordingNotifier()).run(404)


def test_background_scans_respect_the_queue_size(database: str, scans: ScanStore) -> None:
    scanner = FakeScanner({22: "SSH"})
    scanner.release.clear()
    runner = ScanRunner(database, scanner, RecordingNotifier(), workers=1, queue_size=2)
    first, second, third = (new_scan(database) for _ in range(3))
    assert runner.submit(first) is True
    assert runner.submit(second) is True
    assert runner.submit(third) is False  # one running and one waiting fill the queue
    scanner.release.set()
    runner.shutdown()
    assert [scan.status for scan in scans.list_scans()] == ["queued", "done", "done"]
    assert runner.slots.acquire(blocking=False)  # the finished scans gave their places back


def test_a_crash_outside_the_scan_is_logged(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    runner = ScanRunner(str(tmp_path), FakeScanner(), RecordingNotifier())  # a directory is not a database
    assert runner.submit(1) is True
    runner.shutdown()
    assert "Scan 1 crashed" in caplog.text


def test_scans_left_unfinished_are_failed_at_startup(database: str, scans: ScanStore) -> None:
    scan_id = new_scan(database)
    assert ScanRunner(database, FakeScanner(), RecordingNotifier()).fail_unfinished() == 1
    scan = scans.get(scan_id)
    assert scan is not None
    assert (scan.status, scan.error) == ("failed", INTERRUPTED)
