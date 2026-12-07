from dataclasses import dataclass
from datetime import timedelta
lazy from datetime import datetime

from minisoc.detection import AlertService, BruteForceRule, PortScanRule
from minisoc.storage import Alert, Event, NewAlert, Severity
from tests.conftest import RecordingNotifier

EVENT = Event(1, "sensor-1", "203.0.113.7", 40000, 2222, "ssh", "", "now")
WINDOW = timedelta(minutes=5)


@dataclass
class FakeCounts:
    hits: int = 0
    ports: int = 0

    def count_hits(self, _src_ip: str, _dst_port: int, _since: datetime) -> int:
        return self.hits

    def distinct_ports(self, _src_ip: str, _since: datetime) -> int:
        return self.ports


class FakeAlertStore:
    """Opens each (rule, source) once, like the unique index of the real store."""

    def __init__(self) -> None:
        self.open: dict[tuple[str, str], Alert] = {}

    def add(self, alert: NewAlert) -> Alert | None:
        if (alert.rule, alert.source) in self.open:
            return None
        created = Alert(len(self.open) + 1, alert.rule, alert.severity, alert.source, alert.message, "open", "", "")
        self.open[alert.rule, alert.source] = created
        return created


def test_brute_force_rule_fires_at_the_threshold() -> None:
    rule = BruteForceRule(hits=3, window=WINDOW)
    assert rule.check(EVENT, FakeCounts(hits=2)) is None
    assert rule.check(EVENT, FakeCounts(hits=3)) == NewAlert(
        "honeypot-bruteforce", Severity.HIGH, "203.0.113.7", "3 connections to ssh port 2222 within 5 min"
    )


def test_port_scan_rule_fires_at_the_threshold() -> None:
    rule = PortScanRule(ports=4, window=timedelta(minutes=10))
    assert rule.check(EVENT, FakeCounts(ports=3)) is None
    assert rule.check(EVENT, FakeCounts(ports=4)) == NewAlert(
        "port-scan", Severity.MEDIUM, "203.0.113.7", "4 different honeypot ports within 10 min"
    )


def test_alert_service_notifies_only_new_alerts() -> None:
    notifier = RecordingNotifier()
    service = AlertService(FakeAlertStore(), notifier)
    rules = [BruteForceRule(3, WINDOW), PortScanRule(3, WINDOW)]

    first = service.evaluate(EVENT, FakeCounts(hits=5, ports=5), rules)
    assert [alert.rule for alert in first] == ["honeypot-bruteforce", "port-scan"]
    assert service.evaluate(EVENT, FakeCounts(hits=6, ports=6), rules) == []
    assert notifier.alerts == first
