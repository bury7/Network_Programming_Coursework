import sqlite3
from contextlib import closing
from datetime import timedelta
lazy from collections.abc import Iterator
lazy from pathlib import Path

import pytest

from minisoc.storage import EventStore, LoginThrottle, ScanStore, TargetStore, UserStore, connect, utcnow


@pytest.fixture
def connection(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    with closing(connect(tmp_path / "db.sqlite")) as connection:
        yield connection


def test_passwords_are_hashed_and_roles_checked(connection: sqlite3.Connection) -> None:
    users = UserStore(connection)
    users.save("dave", "dave-password", "admin")
    stored = connection.execute("SELECT password_hash FROM users").fetchone()[0]
    assert "dave-password" not in stored
    assert users.verify("dave", "dave-password") == {"username": "dave", "role": "admin"}
    with pytest.raises(sqlite3.IntegrityError):
        users.save("eve", "eve-password", "root")


def test_old_login_failures_fall_out_of_the_window(connection: sqlite3.Connection) -> None:
    LoginThrottle(connection, timedelta(minutes=15)).record_failure("x", "192.0.2.1")
    assert LoginThrottle(connection, timedelta(minutes=15)).recent_failures("192.0.2.1") == 1
    assert LoginThrottle(connection, timedelta(seconds=-1)).recent_failures("192.0.2.1") == 0


def test_detection_counters_respect_the_window(connection: sqlite3.Connection) -> None:
    events = EventStore(connection)
    for port in (22, 22, 80):
        events.add("s", {"src_ip": "192.0.2.1", "src_port": 1, "dst_port": port, "service": "x", "payload": ""})
    hour_ago = utcnow() - timedelta(hours=1)
    assert events.count_hits("192.0.2.1", 22, hour_ago) == 2
    assert events.distinct_ports("192.0.2.1", hour_ago) == 2
    assert events.distinct_ports("192.0.2.1", utcnow() + timedelta(hours=1)) == 0


def test_deleting_a_target_deletes_its_scans(connection: sqlite3.Connection) -> None:
    target = TargetStore(connection).add({"name": "t", "host": "127.0.0.1", "ports": "22"}, "admin")
    scans = ScanStore(connection)
    scan = scans.create(target["id"], "admin")
    scans.finish(scan["id"], {22: "SSH"})
    TargetStore(connection).delete(target["id"])
    assert scans.get(scan["id"]) is None
    assert connection.execute("SELECT count(*) FROM scan_results").fetchone()[0] == 0
