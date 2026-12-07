import hashlib
import secrets
import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Any, TypedDict
lazy from pathlib import Path

from werkzeug.security import check_password_hash, generate_password_hash

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'analyst')),
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS login_failures (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL,
    remote_addr TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS login_failures_addr ON login_failures (remote_addr, created_at);
CREATE TABLE IF NOT EXISTS sensors (
    name TEXT PRIMARY KEY,
    key_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    last_seen TEXT
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    sensor TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    src_port INTEGER NOT NULL,
    dst_port INTEGER NOT NULL,
    service TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_source ON events (src_ip, created_at);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high')),
    source TEXT NOT NULL,
    message TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'closed')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS targets (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    host TEXT NOT NULL,
    ports TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY,
    target_id INTEGER NOT NULL REFERENCES targets (id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'done', 'failed')),
    requested_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    finished_at TEXT,
    error TEXT
);
CREATE TABLE IF NOT EXISTS scan_results (
    scan_id INTEGER NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    port INTEGER NOT NULL,
    banner TEXT NOT NULL,
    PRIMARY KEY (scan_id, port)
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL,
    action TEXT NOT NULL,
    details TEXT NOT NULL,
    remote_addr TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ip_intel (
    ip TEXT PRIMARY KEY,
    country TEXT NOT NULL,
    asn TEXT NOT NULL,
    isp TEXT NOT NULL,
    fetched_at TEXT NOT NULL
);
"""
ROLES = ("admin", "analyst")
SEVERITIES = ("low", "medium", "high")
ALERT_STATUSES = ("open", "acknowledged", "closed")
DUMMY_HASH = generate_password_hash("unused")

type Row = dict[str, Any]


class NewEvent(TypedDict):
    src_ip: str
    src_port: int
    dst_port: int
    service: str
    payload: str


class NewTarget(TypedDict):
    name: str
    host: str
    ports: str


def utcnow() -> datetime:
    return datetime.now(UTC)


def timestamp(moment: datetime | None = None) -> str:
    return (moment or utcnow()).isoformat(timespec="seconds")


def connect(database: str | Path) -> sqlite3.Connection:
    connection = sqlite3.connect(database, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.executescript(SCHEMA)
    return connection


def hash_key(key: str) -> str:
    # Sensor keys are random 256-bit tokens, so a fast hash is enough; passwords use a slow one.
    return hashlib.sha256(key.encode()).hexdigest()


def as_dict(row: sqlite3.Row | None) -> Row | None:
    return dict(row) if row else None


class UserStore:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection

    def save(self, username: str, password: str, role: str = "analyst") -> None:
        with self.connection:
            self.connection.execute(
                "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?) "
                "ON CONFLICT (username) DO UPDATE SET password_hash = excluded.password_hash, role = excluded.role",
                (username, generate_password_hash(password), role, timestamp()),
            )

    def update(self, username: str, *, password: str | None = None, role: str | None = None) -> None:
        """Change the password, the role or both; a None field keeps its current value."""
        password_hash = generate_password_hash(password) if password is not None else None
        with self.connection:
            self.connection.execute(
                "UPDATE users SET password_hash = coalesce(?, password_hash), role = coalesce(?, role) "
                "WHERE username = ?",
                (password_hash, role, username),
            )

    def verify(self, username: str, password: str) -> Row | None:
        row = self.connection.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        # Hash for unknown users too, so the response time does not reveal which usernames exist.
        password_matches = check_password_hash(row["password_hash"] if row else DUMMY_HASH, password)
        return {"username": row["username"], "role": row["role"]} if row and password_matches else None

    def list_users(self) -> list[Row]:
        return [dict(row) for row in self.connection.execute("SELECT username, role, created_at FROM users")]

    def get(self, username: str) -> Row | None:
        query = "SELECT username, role, created_at FROM users WHERE username = ?"
        return as_dict(self.connection.execute(query, (username,)).fetchone())

    def delete(self, username: str) -> bool:
        with self.connection:
            return self.connection.execute("DELETE FROM users WHERE username = ?", (username,)).rowcount > 0

    def count_admins(self) -> int:
        return self.connection.execute("SELECT count(*) FROM users WHERE role = 'admin'").fetchone()[0]


class LoginThrottle:
    def __init__(self, connection: sqlite3.Connection, window: timedelta) -> None:
        self.connection = connection
        self.window = window

    def record_failure(self, username: str, remote_addr: str) -> None:
        with self.connection:
            self.connection.execute(
                "INSERT INTO login_failures (username, remote_addr, created_at) VALUES (?, ?, ?)",
                (username, remote_addr, timestamp()),
            )

    def recent_failures(self, remote_addr: str) -> int:
        since = timestamp(utcnow() - self.window)
        query = "SELECT count(*) FROM login_failures WHERE remote_addr = ? AND created_at >= ?"
        return self.connection.execute(query, (remote_addr, since)).fetchone()[0]


class SensorStore:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection

    def save(self, name: str, key: str | None = None) -> str:
        """Create a sensor or rotate its key. Returns the plain key, which is never stored."""
        key = key or secrets.token_urlsafe(32)
        try:
            with self.connection:
                self.connection.execute(
                    "INSERT INTO sensors (name, key_hash, created_at) VALUES (?, ?, ?) "
                    "ON CONFLICT (name) DO UPDATE SET key_hash = excluded.key_hash",
                    (name, hash_key(key), timestamp()),
                )
        except sqlite3.IntegrityError:
            msg = "this key is already used by another sensor"
            raise ValueError(msg) from None
        return key

    def create(self, name: str) -> str | None:
        """Create a sensor with a new random key and return the key, or None if the name is taken."""
        while True:
            key = secrets.token_urlsafe(32)
            with self.connection:
                row = self.connection.execute(
                    "INSERT INTO sensors (name, key_hash, created_at) VALUES (?, ?, ?) "
                    "ON CONFLICT DO NOTHING RETURNING name",
                    (name, hash_key(key), timestamp()),
                ).fetchone()
            if row is not None:
                return key
            if self.connection.execute("SELECT 1 FROM sensors WHERE name = ?", (name,)).fetchone():
                return None
            # The random key collided with another sensor's key: draw a new one.

    def authenticate(self, key: str) -> str | None:
        with self.connection:
            row = self.connection.execute(
                "UPDATE sensors SET last_seen = ? WHERE key_hash = ? RETURNING name", (timestamp(), hash_key(key))
            ).fetchone()
        return row["name"] if row else None

    def list_sensors(self) -> list[Row]:
        query = "SELECT name, created_at, last_seen FROM sensors ORDER BY name"
        return [dict(row) for row in self.connection.execute(query)]

    def delete(self, name: str) -> bool:
        with self.connection:
            return self.connection.execute("DELETE FROM sensors WHERE name = ?", (name,)).rowcount > 0


class EventStore:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection

    def add(self, sensor: str, event: NewEvent) -> Row:
        with self.connection:
            return dict(
                self.connection.execute(
                    "INSERT INTO events (sensor, src_ip, src_port, dst_port, service, payload, created_at) "
                    "VALUES (:sensor, :src_ip, :src_port, :dst_port, :service, :payload, :created_at) RETURNING *",
                    {**event, "sensor": sensor, "created_at": timestamp()},
                ).fetchone()
            )

    def get(self, event_id: int) -> Row | None:
        return as_dict(self.connection.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone())

    def list_events(self, filters: dict[str, object], limit: int, offset: int) -> list[Row]:
        conditions = [f"{column} = :{column}" for column in ("src_ip", "dst_port", "sensor") if column in filters]
        if "since" in filters:
            conditions.append("created_at >= :since")
        where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        query = f"SELECT * FROM events {where} ORDER BY id DESC LIMIT :limit OFFSET :offset"  # noqa: S608
        rows = self.connection.execute(query, {**filters, "limit": limit, "offset": offset})
        return [dict(row) for row in rows]

    def delete(self, event_id: int) -> bool:
        with self.connection:
            return self.connection.execute("DELETE FROM events WHERE id = ?", (event_id,)).rowcount > 0

    def count_hits(self, src_ip: str, dst_port: int, since: datetime) -> int:
        query = "SELECT count(*) FROM events WHERE src_ip = ? AND dst_port = ? AND created_at >= ?"
        return self.connection.execute(query, (src_ip, dst_port, timestamp(since))).fetchone()[0]

    def distinct_ports(self, src_ip: str, since: datetime) -> int:
        query = "SELECT count(DISTINCT dst_port) FROM events WHERE src_ip = ? AND created_at >= ?"
        return self.connection.execute(query, (src_ip, timestamp(since))).fetchone()[0]

    def summary(self, top: int) -> Row:
        total = self.connection.execute("SELECT count(*) FROM events").fetchone()[0]
        sources = self.connection.execute(
            "SELECT src_ip, count(*) AS events FROM events GROUP BY src_ip ORDER BY events DESC, src_ip LIMIT ?",
            (top,),
        )
        ports = self.connection.execute(
            "SELECT dst_port, service, count(*) AS events FROM events "
            "GROUP BY dst_port, service ORDER BY events DESC, dst_port LIMIT ?",
            (top,),
        )
        return {
            "total": total,
            "top_sources": [dict(row) for row in sources],
            "top_ports": [dict(row) for row in ports],
        }


class AlertStore:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection

    def is_open(self, rule: str, source: str) -> bool:
        query = "SELECT 1 FROM alerts WHERE rule = ? AND source = ? AND status != 'closed'"
        return self.connection.execute(query, (rule, source)).fetchone() is not None

    def add(self, rule: str, severity: str, source: str, message: str) -> Row:
        now = timestamp()
        with self.connection:
            return dict(
                self.connection.execute(
                    "INSERT INTO alerts (rule, severity, source, message, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?) RETURNING *",
                    (rule, severity, source, message, now, now),
                ).fetchone()
            )

    def list_alerts(self, status: str | None, severity: str | None) -> list[Row]:
        rows = self.connection.execute(
            "SELECT * FROM alerts WHERE (:status IS NULL OR status = :status) "
            "AND (:severity IS NULL OR severity = :severity) ORDER BY id DESC",
            {"status": status, "severity": severity},
        )
        return [dict(row) for row in rows]

    def get(self, alert_id: int) -> Row | None:
        return as_dict(self.connection.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone())

    def set_status(self, alert_id: int, status: str) -> Row | None:
        with self.connection:
            row = self.connection.execute(
                "UPDATE alerts SET status = ?, updated_at = ? WHERE id = ? RETURNING *",
                (status, timestamp(), alert_id),
            ).fetchone()
        return as_dict(row)

    def counts(self) -> Row:
        rows = self.connection.execute("SELECT status, count(*) FROM alerts GROUP BY status").fetchall()
        return dict.fromkeys(ALERT_STATUSES, 0) | {row[0]: row[1] for row in rows}


class TargetStore:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection

    def add(self, target: NewTarget, created_by: str) -> Row:
        with self.connection:
            return dict(
                self.connection.execute(
                    "INSERT INTO targets (name, host, ports, created_by, created_at) "
                    "VALUES (:name, :host, :ports, :created_by, :created_at) RETURNING *",
                    {**target, "created_by": created_by, "created_at": timestamp()},
                ).fetchone()
            )

    def list_targets(self) -> list[Row]:
        return [dict(row) for row in self.connection.execute("SELECT * FROM targets ORDER BY id")]

    def get(self, target_id: int) -> Row | None:
        return as_dict(self.connection.execute("SELECT * FROM targets WHERE id = ?", (target_id,)).fetchone())

    def update(self, target_id: int, target: NewTarget) -> Row | None:
        with self.connection:
            row = self.connection.execute(
                "UPDATE targets SET name = :name, host = :host, ports = :ports WHERE id = :id RETURNING *",
                {**target, "id": target_id},
            ).fetchone()
        return as_dict(row)

    def delete(self, target_id: int) -> bool:
        with self.connection:
            return self.connection.execute("DELETE FROM targets WHERE id = ?", (target_id,)).rowcount > 0

    def clear(self) -> int:
        with self.connection:
            return self.connection.execute("DELETE FROM targets").rowcount


class ScanStore:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection

    def create(self, target_id: int, requested_by: str) -> Row:
        with self.connection:
            return dict(
                self.connection.execute(
                    "INSERT INTO scans (target_id, status, requested_by, created_at) "
                    "VALUES (?, 'queued', ?, ?) RETURNING *",
                    (target_id, requested_by, timestamp()),
                ).fetchone()
            )

    def mark_running(self, scan_id: int) -> None:
        with self.connection:
            self.connection.execute("UPDATE scans SET status = 'running' WHERE id = ?", (scan_id,))

    def finish(self, scan_id: int, open_ports: dict[int, str]) -> None:
        with self.connection:
            self.connection.executemany(
                "INSERT INTO scan_results (scan_id, port, banner) VALUES (?, ?, ?)",
                [(scan_id, port, banner) for port, banner in open_ports.items()],
            )
            self.connection.execute(
                "UPDATE scans SET status = 'done', finished_at = ? WHERE id = ?", (timestamp(), scan_id)
            )

    def fail(self, scan_id: int, error: str) -> None:
        with self.connection:
            self.connection.execute(
                "UPDATE scans SET status = 'failed', finished_at = ?, error = ? WHERE id = ?",
                (timestamp(), error, scan_id),
            )

    def open_ports(self, scan_id: int) -> dict[int, str]:
        rows = self.connection.execute(
            "SELECT port, banner FROM scan_results WHERE scan_id = ? ORDER BY port", (scan_id,)
        )
        return {row["port"]: row["banner"] for row in rows}

    def get(self, scan_id: int) -> Row | None:
        scan = as_dict(self.connection.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone())
        if scan is not None:
            scan["open_ports"] = [
                {"port": port, "banner": banner} for port, banner in self.open_ports(scan_id).items()
            ]
        return scan

    def list_scans(self, target_id: int | None = None) -> list[Row]:
        rows = self.connection.execute(
            "SELECT * FROM scans WHERE :target_id IS NULL OR target_id = :target_id ORDER BY id DESC",
            {"target_id": target_id},
        )
        return [dict(row) for row in rows]

    def previous_done(self, target_id: int, before_id: int) -> int | None:
        row = self.connection.execute(
            "SELECT id FROM scans WHERE target_id = ? AND id < ? AND status = 'done' ORDER BY id DESC LIMIT 1",
            (target_id, before_id),
        ).fetchone()
        return row["id"] if row else None


class AuditLog:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection

    def add(self, username: str, action: str, details: str, remote_addr: str) -> None:
        with self.connection:
            self.connection.execute(
                "INSERT INTO audit_log (username, action, details, remote_addr, created_at) VALUES (?, ?, ?, ?, ?)",
                (username, action, details, remote_addr, timestamp()),
            )

    def list_entries(self, username: str | None, limit: int, offset: int) -> list[Row]:
        rows = self.connection.execute(
            "SELECT * FROM audit_log WHERE :username IS NULL OR username = :username "
            "ORDER BY id DESC LIMIT :limit OFFSET :offset",
            {"username": username, "limit": limit, "offset": offset},
        )
        return [dict(row) for row in rows]


class IntelStore:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection

    def get(self, ip: str, max_age: timedelta) -> Row | None:
        row = self.connection.execute(
            "SELECT ip, country, asn, isp FROM ip_intel WHERE ip = ? AND fetched_at >= ?",
            (ip, timestamp(utcnow() - max_age)),
        ).fetchone()
        return as_dict(row)

    def save(self, ip: str, country: str, asn: str, isp: str) -> None:
        with self.connection:
            self.connection.execute(
                "INSERT OR REPLACE INTO ip_intel (ip, country, asn, isp, fetched_at) VALUES (?, ?, ?, ?, ?)",
                (ip, country, asn, isp, timestamp()),
            )
