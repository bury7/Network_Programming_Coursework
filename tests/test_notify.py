import threading

import requests
lazy import pytest

from minisoc.notify import BackgroundNotifier, NullNotifier, TelegramNotifier, build_notifier
from minisoc.storage import Alert

ALERT = Alert(7, "port-scan", "medium", "198.51.100.4", "3 ports", "open", "now", "now")


class FakeResponse:
    def __init__(self, status: int) -> None:
        self.status = status

    def raise_for_status(self) -> None:
        if self.status >= 400:
            raise requests.HTTPError(str(self.status))


class FakeSession:
    def __init__(self, status: int = 200) -> None:
        self.status = status
        self.calls: list[tuple[str, dict[str, object]]] = []

    def post(self, url: str, **kwargs: object) -> FakeResponse:
        self.calls.append((url, kwargs))
        return FakeResponse(self.status)


def test_without_a_token_or_chat_nothing_is_sent() -> None:
    assert isinstance(build_notifier(None, "1"), NullNotifier)
    assert isinstance(build_notifier("token", None), NullNotifier)
    NullNotifier().send_alert(ALERT)


def test_with_a_token_and_chat_alerts_go_to_telegram_in_the_background() -> None:
    notifier = build_notifier("token", "42")
    assert isinstance(notifier, BackgroundNotifier)
    assert isinstance(notifier.notifier, TelegramNotifier)


def test_send_alert_posts_to_the_bot_api() -> None:
    session = FakeSession()
    TelegramNotifier("123:abc", "42", session).send_alert(ALERT)
    url, kwargs = session.calls[0]
    assert url == "https://api.telegram.org/bot123:abc/sendMessage"
    assert kwargs["json"]["chat_id"] == "42"
    assert kwargs["json"]["text"].startswith("🟠 Mini-SOC alert #7 [medium]\nRule: port-scan\nSource: 198.51.100.4")


def test_delivery_failure_is_logged_without_the_token(caplog: pytest.LogCaptureFixture) -> None:
    notifier = TelegramNotifier("secret-token", "42", FakeSession(500))
    assert notifier.send("hi") is False
    assert "HTTPError" in caplog.text
    assert "secret-token" not in caplog.text


class SlowNotifier:
    def __init__(self) -> None:
        self.release = threading.Event()
        self.alerts: list[Alert] = []

    def send_alert(self, alert: Alert) -> None:
        self.release.wait(5)
        if alert.id == 0:
            msg = "boom"
            raise RuntimeError(msg)
        self.alerts.append(alert)


def test_background_notifier_does_not_wait_for_delivery(caplog: pytest.LogCaptureFixture) -> None:
    slow = SlowNotifier()
    notifier = BackgroundNotifier(slow)
    notifier.send_alert(ALERT)
    notifier.send_alert(Alert(0, "x", "low", "y", "z", "open", "now", "now"))
    assert slow.alerts == []  # send_alert returned before the delivery finished
    slow.release.set()
    notifier.shutdown()
    assert slow.alerts == [ALERT]
    assert "Alert notification failed" in caplog.text
