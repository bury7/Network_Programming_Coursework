"""SQLite storage: the schema, the row types and one store per table group.

Nothing outside this package imports sqlite3.
"""

from sqlite3 import Connection, IntegrityError

from minisoc.storage.base import Store, timestamp, utcnow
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
    Severity,
    Target,
    User,
)
from minisoc.storage.schema import connect, init_db
from minisoc.storage.stores import (
    AlertStore,
    AuditLog,
    EventStore,
    IntelStore,
    LoginThrottle,
    ScanStore,
    SensorStore,
    TargetStore,
    UserStore,
)

__all__ = [
    "Alert",
    "AlertStatus",
    "AlertStore",
    "AuditEntry",
    "AuditLog",
    "Connection",
    "Event",
    "EventStore",
    "Identity",
    "IntegrityError",
    "IntelStore",
    "IpInfo",
    "LoginThrottle",
    "NewAlert",
    "NewEvent",
    "NewTarget",
    "OpenPort",
    "Role",
    "Scan",
    "ScanStatus",
    "ScanStore",
    "Sensor",
    "SensorStore",
    "Severity",
    "Store",
    "Target",
    "TargetStore",
    "User",
    "UserStore",
    "connect",
    "init_db",
    "timestamp",
    "utcnow",
]
