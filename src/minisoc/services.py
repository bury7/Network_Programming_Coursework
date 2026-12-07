"""What the routes use: app-wide components built once, and per-request stores over one connection."""

from dataclasses import dataclass

from flask import current_app, g

from minisoc.detection import AlertService
from minisoc.storage import (
    AlertStore,
    AuditLog,
    EventStore,
    IntelStore,
    LoginThrottle,
    ScanStore,
    SensorStore,
    TargetStore,
    UserStore,
    connect,
)
lazy from minisoc.config import Settings
lazy from minisoc.detection import Rule
lazy from minisoc.intel import IpIntel
lazy from minisoc.notify import Notifier
lazy from minisoc.runner import Scanner, ScanRunner
lazy from minisoc.storage import Connection


@dataclass(frozen=True)
class Components:
    """Long-lived parts of the app, built once by create_app."""

    settings: Settings
    notifier: Notifier
    scanner: Scanner
    scan_runner: ScanRunner
    intel: IpIntel
    rules: tuple[Rule, ...]


class Services:
    """The stores and services of one request, all sharing the request's database connection."""

    def __init__(self, connection: Connection, components: Components) -> None:
        self.components = components
        self.settings = components.settings
        self.users = UserStore(connection)
        self.throttle = LoginThrottle(connection, components.settings.login_window)
        self.sensors = SensorStore(connection)
        self.events = EventStore(connection)
        self.alerts = AlertStore(connection)
        self.targets = TargetStore(connection)
        self.scans = ScanStore(connection)
        self.audit_log = AuditLog(connection)
        self.intel_cache = IntelStore(connection)
        self.alert_service = AlertService(self.alerts, components.notifier)


def components() -> Components:
    return current_app.extensions["minisoc"]


def services() -> Services:
    """The services of the current request; the connection is opened on first use and closed on teardown."""
    if "services" not in g:
        g.connection = connect(components().settings.database)
        g.services = Services(g.connection, components())
    return g.services


def close_connection(_error: BaseException | None = None) -> None:
    g.pop("services", None)
    connection = g.pop("connection", None)
    if connection is not None:
        connection.close()
