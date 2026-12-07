"""One store per table group. Every store wraps the connection it is given and never opens its own."""

import secrets
import sqlite3
from dataclasses import asdict
from typing import Any
lazy from datetime import datetime, timedelta

from werkzeug.security import check_password_hash, generate_password_hash

from minisoc.storage.base import Store, hash_key, timestamp, utcnow
from minisoc.storage.models import (
    Alert,
    AlertStatus,
    AuditEntry,
    Event,
    Identity,
    IpInfo,
    NewAlert,
    NewEvent,
    NewTarget,
    OpenPort,
    Role,
    Scan,
    ScanStatus,
    Sensor,
    Target,
    User,
)

DUMMY_HASH = generate_password_hash("unused")
USER_COLUMNS = "username, role, created_at"


class UserStore(Store):
    def save(self, username: str, password: str, role: Role | str = Role.ANALYST) -> None:
        """Create a user or replace the password and role of an existing one."""
        self.write(
            "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT (username) DO UPDATE SET password_hash = excluded.password_hash, role = excluded.role",
            (username, generate_password_hash(password), role, timestamp()),
        )

    def update(self, username: str, *, password: str | None = None, role: Role | str | None = None) -> None:
        """Change the password, the role or both; a None field keeps its current value."""
        password_hash = generate_password_hash(password) if password is not None else None
        self.write(
            "UPDATE users SET password_hash = coalesce(?, password_hash), role = coalesce(?, role) WHERE username = ?",
            (password_hash, role, username),
        )

    def verify(self, username: str, password: str) -> Identity | None:
        row = self.connection.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        # Hash for unknown users too, so the response time does not reveal which usernames exist.
        password_matches = check_password_hash(row["password_hash"] if row else DUMMY_HASH, password)
        return Identity(row["username"], row["role"]) if row and password_matches else None

    def list_users(self) -> list[User]:
        return self.all(User, f"SELECT {USER_COLUMNS} FROM users")  # noqa: S608

    def get(self, username: str) -> User | None:
        return self.one(User, f"SELECT {USER_COLUMNS} FROM users WHERE username = ?", (username,))  # noqa: S608

    def delete(self, username: str) -> bool:
        return self.write("DELETE FROM users WHERE username = ?", (username,)) > 0

    def count_admins(self) -> int:
        return self.scalar("SELECT count(*) FROM users WHERE role = ?", (Role.ADMIN,))


class LoginThrottle(Store):
    def __init__(self, connection: sqlite3.Connection, window: timedelta) -> None:
        super().__init__(connection)
        self.window = window

    def record_failure(self, username: str, remote_addr: str) -> None:
        self.write(
            "INSERT INTO login_failures (username, remote_addr, created_at) VALUES (?, ?, ?)",
            (username, remote_addr, timestamp()),
        )

    def recent_failures(self, remote_addr: str) -> int:
        query = "SELECT count(*) FROM login_failures WHERE remote_addr = ? AND created_at >= ?"
        return self.scalar(query, (remote_addr, timestamp(utcnow() - self.window)))


class SensorStore(Store):
    def save(self, name: str, key: str | None = None) -> str:
        """Create a sensor or rotate its key. Returns the plain key, which is never stored."""
        key = key or secrets.token_urlsafe(32)
        try:
            self.write(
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
            created = self.write_value(
                "INSERT INTO sensors (name, key_hash, created_at) VALUES (?, ?, ?) "
                "ON CONFLICT DO NOTHING RETURNING name",
                (name, hash_key(key), timestamp()),
            )
            if created is not None:
                return key
            if self.scalar("SELECT count(*) FROM sensors WHERE name = ?", (name,)):
                return None
            # The random key collided with the key of another sensor: draw a new one.

    def authenticate(self, key: str) -> str | None:
        """Return the name of the sensor with this key and mark it as seen, or None for an unknown key."""
        name = self.write_value(
            "UPDATE sensors SET last_seen = ? WHERE key_hash = ? RETURNING name", (timestamp(), hash_key(key))
        )
        return str(name) if name is not None else None

    def list_sensors(self) -> list[Sensor]:
        return self.all(Sensor, "SELECT name, created_at, last_seen FROM sensors ORDER BY name")

    def delete(self, name: str) -> bool:
        return self.write("DELETE FROM sensors WHERE name = ?", (name,)) > 0


class EventStore(Store):
    def add(self, sensor: str, event: NewEvent) -> Event:
        created = self.write_one(
            Event,
            "INSERT INTO events (sensor, src_ip, src_port, dst_port, service, payload, created_at) "
            "VALUES (:sensor, :src_ip, :src_port, :dst_port, :service, :payload, :created_at) RETURNING *",
            {**asdict(event), "sensor": sensor, "created_at": timestamp()},
        )
        assert created is not None  # noqa: S101 - an INSERT ... RETURNING always returns its row
        return created

    def get(self, event_id: int) -> Event | None:
        return self.one(Event, "SELECT * FROM events WHERE id = ?", (event_id,))

    def list_events(self, filters: dict[str, object], limit: int, offset: int) -> list[Event]:
        conditions = [f"{column} = :{column}" for column in ("src_ip", "dst_port", "sensor") if column in filters]
        if "since" in filters:
            conditions.append("created_at >= :since")
        where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        query = f"SELECT * FROM events {where} ORDER BY id DESC LIMIT :limit OFFSET :offset"  # noqa: S608
        return self.all(Event, query, {**filters, "limit": limit, "offset": offset})

    def delete(self, event_id: int) -> bool:
        return self.write("DELETE FROM events WHERE id = ?", (event_id,)) > 0

    def count_hits(self, src_ip: str, dst_port: int, since: datetime) -> int:
        query = "SELECT count(*) FROM events WHERE src_ip = ? AND dst_port = ? AND created_at >= ?"
        return self.scalar(query, (src_ip, dst_port, timestamp(since)))

    def distinct_ports(self, src_ip: str, since: datetime) -> int:
        query = "SELECT count(DISTINCT dst_port) FROM events WHERE src_ip = ? AND created_at >= ?"
        return self.scalar(query, (src_ip, timestamp(since)))

    def summary(self, top: int) -> dict[str, Any]:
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
            "total": self.scalar("SELECT count(*) FROM events"),
            "top_sources": [dict(row) for row in sources],
            "top_ports": [dict(row) for row in ports],
        }


class AlertStore(Store):
    def add(self, alert: NewAlert) -> Alert | None:
        """Create the alert, or return None when the same rule is already open (or acknowledged) for the source.

        The unique partial index alerts_one_open makes this atomic, so concurrent requests cannot both create it.
        """
        now = timestamp()
        return self.write_one(
            Alert,
            "INSERT INTO alerts (rule, severity, source, message, created_at, updated_at) "
            "VALUES (:rule, :severity, :source, :message, :now, :now) ON CONFLICT DO NOTHING RETURNING *",
            {**asdict(alert), "now": now},
        )

    def list_alerts(self, status: str | None, severity: str | None) -> list[Alert]:
        return self.all(
            Alert,
            "SELECT * FROM alerts WHERE (:status IS NULL OR status = :status) "
            "AND (:severity IS NULL OR severity = :severity) ORDER BY id DESC",
            {"status": status, "severity": severity},
        )

    def get(self, alert_id: int) -> Alert | None:
        return self.one(Alert, "SELECT * FROM alerts WHERE id = ?", (alert_id,))

    def set_status(self, alert_id: int, status: AlertStatus | str) -> Alert | None:
        """Change the status; raises sqlite3.IntegrityError when reopening would duplicate an open alert."""
        return self.write_one(
            Alert,
            "UPDATE alerts SET status = ?, updated_at = ? WHERE id = ? RETURNING *",
            (status, timestamp(), alert_id),
        )

    def counts(self) -> dict[str, int]:
        rows = self.connection.execute("SELECT status, count(*) FROM alerts GROUP BY status").fetchall()
        return dict.fromkeys(AlertStatus, 0) | {row[0]: row[1] for row in rows}


class TargetStore(Store):
    def add(self, target: NewTarget, created_by: str) -> Target:
        created = self.write_one(
            Target,
            "INSERT INTO targets (name, host, ports, created_by, created_at) "
            "VALUES (:name, :host, :ports, :created_by, :created_at) RETURNING *",
            {**asdict(target), "created_by": created_by, "created_at": timestamp()},
        )
        assert created is not None  # noqa: S101 - an INSERT ... RETURNING always returns its row
        return created

    def list_targets(self) -> list[Target]:
        return self.all(Target, "SELECT * FROM targets ORDER BY id")

    def get(self, target_id: int) -> Target | None:
        return self.one(Target, "SELECT * FROM targets WHERE id = ?", (target_id,))

    def update(self, target_id: int, target: NewTarget) -> Target | None:
        return self.write_one(
            Target,
            "UPDATE targets SET name = :name, host = :host, ports = :ports WHERE id = :id RETURNING *",
            {**asdict(target), "id": target_id},
        )

    def delete(self, target_id: int) -> bool:
        return self.write("DELETE FROM targets WHERE id = ?", (target_id,)) > 0

    def clear(self) -> int:
        return self.write("DELETE FROM targets")


class ScanStore(Store):
    def create(self, target_id: int, requested_by: str) -> Scan:
        created = self.write_one(
            Scan,
            "INSERT INTO scans (target_id, status, requested_by, created_at) VALUES (?, ?, ?, ?) RETURNING *",
            (target_id, ScanStatus.QUEUED, requested_by, timestamp()),
        )
        assert created is not None  # noqa: S101 - an INSERT ... RETURNING always returns its row
        return created

    def mark_running(self, scan_id: int) -> None:
        self.write("UPDATE scans SET status = ? WHERE id = ?", (ScanStatus.RUNNING, scan_id))

    def finish(self, scan_id: int, open_ports: dict[int, str]) -> None:
        with self.connection:
            self.connection.executemany(
                "INSERT INTO scan_results (scan_id, port, banner) VALUES (?, ?, ?)",
                [(scan_id, port, banner) for port, banner in open_ports.items()],
            )
            self.connection.execute(
                "UPDATE scans SET status = ?, finished_at = ? WHERE id = ?", (ScanStatus.DONE, timestamp(), scan_id)
            )

    def fail(self, scan_id: int, error: str) -> None:
        self.write(
            "UPDATE scans SET status = ?, finished_at = ?, error = ? WHERE id = ?",
            (ScanStatus.FAILED, timestamp(), error, scan_id),
        )

    def fail_unfinished(self, error: str) -> int:
        """Mark every queued or running scan failed; used at startup, when no worker can still own one."""
        return self.write(
            "UPDATE scans SET status = ?, finished_at = ?, error = ? WHERE status IN (?, ?)",
            (ScanStatus.FAILED, timestamp(), error, ScanStatus.QUEUED, ScanStatus.RUNNING),
        )

    def open_ports(self, scan_id: int) -> list[OpenPort]:
        return self.all(OpenPort, "SELECT port, banner FROM scan_results WHERE scan_id = ? ORDER BY port", (scan_id,))

    def get(self, scan_id: int) -> Scan | None:
        return self.one(Scan, "SELECT * FROM scans WHERE id = ?", (scan_id,))

    def list_scans(self, target_id: int | None = None) -> list[Scan]:
        return self.all(
            Scan,
            "SELECT * FROM scans WHERE :target_id IS NULL OR target_id = :target_id ORDER BY id DESC",
            {"target_id": target_id},
        )

    def previous_done(self, scan: Scan) -> Scan | None:
        """The last finished scan of the same target before this one."""
        return self.one(
            Scan,
            "SELECT * FROM scans WHERE target_id = ? AND id < ? AND status = ? ORDER BY id DESC LIMIT 1",
            (scan.target_id, scan.id, ScanStatus.DONE),
        )


class AuditLog(Store):
    def add(self, username: str, action: str, details: str, remote_addr: str) -> None:
        self.write(
            "INSERT INTO audit_log (username, action, details, remote_addr, created_at) VALUES (?, ?, ?, ?, ?)",
            (username, action, details, remote_addr, timestamp()),
        )

    def list_entries(self, username: str | None, limit: int, offset: int) -> list[AuditEntry]:
        return self.all(
            AuditEntry,
            "SELECT * FROM audit_log WHERE :username IS NULL OR username = :username "
            "ORDER BY id DESC LIMIT :limit OFFSET :offset",
            {"username": username, "limit": limit, "offset": offset},
        )


class IntelStore(Store):
    def get(self, ip: str, max_age: timedelta) -> IpInfo | None:
        return self.one(
            IpInfo,
            "SELECT ip, country, asn, isp FROM ip_intel WHERE ip = ? AND fetched_at >= ?",
            (ip, timestamp(utcnow() - max_age)),
        )

    def save(self, info: IpInfo) -> None:
        self.write(
            "INSERT OR REPLACE INTO ip_intel (ip, country, asn, isp, fetched_at) "
            "VALUES (:ip, :country, :asn, :isp, :fetched_at)",
            {**asdict(info), "fetched_at": timestamp()},
        )
