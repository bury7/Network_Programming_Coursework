import sqlite3
from contextlib import closing
from datetime import timedelta
lazy from collections.abc import Iterator
lazy from pathlib import Path

import pytest

from minisoc.storage import (
    AlertStore,
    EventStore,
    Identity,
    LoginThrottle,
    NewAlert,
    NewEvent,
    NewTarget,
    OpenPort,
    ScanStore,
    Severity,
    TargetStore,
    UserStore,
    connect,
    init_db,
    utcnow,
)


@pytest.fixture
def connection(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    init_db(tmp_path / "db.sqlite")
    with closing(connect(tmp_path / "db.sqlite")) as connection:
        yield connection


def test_passwords_are_hashed_and_roles_checked(connection: sqlite3.Connection) -> None:
    users = UserStore(connection)
    users.save("dave", "dave-password", "admin")
    stored = connection.execute("SELECT password_hash FROM users").fetchone()[0]
    assert "dave-password" not in stored
    assert users.verify("dave", "dave-password") == Identity("dave", "admin")
    with pytest.raises(sqlite3.IntegrityError):
        users.save("eve", "eve-password", "root")


def test_update_changes_only_the_given_fields(connection: sqlite3.Connection) -> None:
    users = UserStore(connection)
    users.save("dave", "dave-password", "admin")
    users.update("dave", password="new-password")  # noqa: S106
    assert users.verify("dave", "new-password") == Identity("dave", "admin")
    users.update("dave", role="analyst")
    assert users.verify("dave", "new-password") == Identity("dave", "analyst")


def test_old_login_failures_fall_out_of_the_window(connection: sqlite3.Connection) -> None:
    LoginThrottle(connection, timedelta(minutes=15)).record_failure("x", "192.0.2.1")
    assert LoginThrottle(connection, timedelta(minutes=15)).recent_failures("192.0.2.1") == 1
    assert LoginThrottle(connection, timedelta(seconds=-1)).recent_failures("192.0.2.1") == 0


def test_detection_counters_respect_the_window(connection: sqlite3.Connection) -> None:
    events = EventStore(connection)
    for port in (22, 22, 80):
        events.add("s", NewEvent("192.0.2.1", 1, port, "x", ""))
    hour_ago = utcnow() - timedelta(hours=1)
    assert events.count_hits("192.0.2.1", 22, hour_ago) == 2
    assert events.distinct_ports("192.0.2.1", hour_ago) == 2
    assert events.distinct_ports("192.0.2.1", utcnow() + timedelta(hours=1)) == 0


def test_only_one_alert_per_rule_and_source_is_open(connection: sqlite3.Connection) -> None:
    alerts = AlertStore(connection)
    alert = NewAlert("port-scan", Severity.MEDIUM, "192.0.2.1", "3 ports")
    first = alerts.add(alert)
    assert first is not None
    assert alerts.add(alert) is None
    assert alerts.add(NewAlert("port-scan", Severity.MEDIUM, "192.0.2.2", "3 ports")) is not None

    alerts.set_status(first.id, "closed")
    second = alerts.add(alert)
    assert second is not None
    with pytest.raises(sqlite3.IntegrityError):
        alerts.set_status(first.id, "open")


def test_deleting_a_target_deletes_its_scans(connection: sqlite3.Connection) -> None:
    target = TargetStore(connection).add(NewTarget("t", "127.0.0.1", "22"), "admin")
    scans = ScanStore(connection)
    scan = scans.create(target.id, "admin")
    scans.finish(scan.id, {22: "SSH"})
    assert scans.open_ports(scan.id) == [OpenPort(22, "SSH")]
    TargetStore(connection).delete(target.id)
    assert scans.get(scan.id) is None
    assert connection.execute("SELECT count(*) FROM scan_results").fetchone()[0] == 0


def test_unfinished_scans_are_failed(connection: sqlite3.Connection) -> None:
    target = TargetStore(connection).add(NewTarget("t", "127.0.0.1", "22"), "admin")
    scans = ScanStore(connection)
    queued, running, done = (scans.create(target.id, "admin") for _ in range(3))
    scans.mark_running(running.id)
    scans.finish(done.id, {})
    assert scans.fail_unfinished("restarted") == 2
    assert [(scan.id, scan.status, scan.error) for scan in scans.list_scans(target.id)] == [
        (done.id, "done", None),
        (running.id, "failed", "restarted"),
        (queued.id, "failed", "restarted"),
    ]
