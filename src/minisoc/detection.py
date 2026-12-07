"""Detection rules run on every honeypot event, and the one way to raise an alert."""

from dataclasses import dataclass
from typing import Protocol
lazy from collections.abc import Iterable
lazy from datetime import datetime, timedelta

from minisoc.storage import NewAlert, Severity, utcnow
lazy from minisoc.config import Settings
lazy from minisoc.notify import Notifier
lazy from minisoc.storage import Alert, AlertStore, Event


class EventCounts(Protocol):
    def count_hits(self, src_ip: str, dst_port: int, since: datetime) -> int: ...
    def distinct_ports(self, src_ip: str, since: datetime) -> int: ...


class Rule(Protocol):
    def check(self, event: Event, events: EventCounts) -> NewAlert | None: ...


def minutes(window: timedelta) -> int:
    return int(window.total_seconds() // 60)


@dataclass(frozen=True)
class BruteForceRule:
    """Many connections from one source to the same honeypot port."""

    hits: int
    window: timedelta

    def check(self, event: Event, events: EventCounts) -> NewAlert | None:
        hits = events.count_hits(event.src_ip, event.dst_port, utcnow() - self.window)
        if hits < self.hits:
            return None
        message = f"{hits} connections to {event.service} port {event.dst_port} within {minutes(self.window)} min"
        return NewAlert("honeypot-bruteforce", Severity.HIGH, event.src_ip, message)


@dataclass(frozen=True)
class PortScanRule:
    """One source touching many different honeypot ports."""

    ports: int
    window: timedelta

    def check(self, event: Event, events: EventCounts) -> NewAlert | None:
        ports = events.distinct_ports(event.src_ip, utcnow() - self.window)
        if ports < self.ports:
            return None
        message = f"{ports} different honeypot ports within {minutes(self.window)} min"
        return NewAlert("port-scan", Severity.MEDIUM, event.src_ip, message)


def default_rules(settings: Settings) -> tuple[Rule, ...]:
    return (
        BruteForceRule(settings.bruteforce_hits, settings.detection_window),
        PortScanRule(settings.portscan_ports, settings.detection_window),
    )


class AlertService:
    def __init__(self, alerts: AlertStore, notifier: Notifier) -> None:
        self.alerts = alerts
        self.notifier = notifier

    def raise_alert(self, alert: NewAlert) -> Alert | None:
        """Create and announce the alert, unless the same rule is already open for the source."""
        created = self.alerts.add(alert)
        if created is not None:
            self.notifier.send_alert(created)
        return created

    def evaluate(self, event: Event, events: EventCounts, rules: Iterable[Rule]) -> list[Alert]:
        candidates = [alert for rule in rules if (alert := rule.check(event, events))]
        return [created for alert in candidates if (created := self.raise_alert(alert))]
