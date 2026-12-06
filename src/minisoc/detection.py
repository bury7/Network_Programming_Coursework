"""Detection rules run on every honeypot event, and the shared way to raise an alert."""

from dataclasses import dataclass
from datetime import timedelta
lazy import sqlite3

from minisoc.storage import AlertStore, EventStore, Row, utcnow
lazy from minisoc.notify import TelegramNotifier


@dataclass(frozen=True)
class Thresholds:
    bruteforce_hits: int = 5
    portscan_ports: int = 3
    window: timedelta = timedelta(minutes=5)


def raise_alert(
    connection: sqlite3.Connection,
    notifier: TelegramNotifier,
    alert: tuple[str, str, str, str],
) -> Row | None:
    """Create an alert (rule, severity, source, message) unless the same rule is already open for the source."""
    rule, severity, source, message = alert
    alerts = AlertStore(connection)
    if alerts.is_open(rule, source):
        return None
    created = alerts.add(rule, severity, source, message)
    notifier.send_alert(created)
    return created


def evaluate(
    connection: sqlite3.Connection, notifier: TelegramNotifier, event: Row, thresholds: Thresholds
) -> list[Row]:
    events = EventStore(connection)
    since = utcnow() - thresholds.window
    minutes = int(thresholds.window.total_seconds() // 60)
    src_ip, port = event["src_ip"], event["dst_port"]
    candidates = []

    hits = events.count_hits(src_ip, port, since)
    if hits >= thresholds.bruteforce_hits:
        message = f"{hits} connections to {event['service']} port {port} within {minutes} min"
        candidates.append(("honeypot-bruteforce", "high", src_ip, message))

    ports = events.distinct_ports(src_ip, since)
    if ports >= thresholds.portscan_ports:
        candidates.append(("port-scan", "medium", src_ip, f"{ports} different honeypot ports within {minutes} min"))

    return [alert for candidate in candidates if (alert := raise_alert(connection, notifier, candidate))]
