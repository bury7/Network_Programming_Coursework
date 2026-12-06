import pytest
import requests

from minisoc import notify
from minisoc.notify import TelegramNotifier

ALERT: dict[str, object] = {
    "id": 7,
    "rule": "port-scan",
    "severity": "medium",
    "source": "198.51.100.4",
    "message": "3 ports",
}


class FakeResponse:
    def __init__(self, status: int) -> None:
        self.status = status

    def raise_for_status(self) -> None:
        if self.status >= 400:
            raise requests.HTTPError(str(self.status))


def test_disabled_notifier_sends_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(notify.requests, "post", pytest.fail)
    assert TelegramNotifier(None, "1").send("hi") is False
    assert TelegramNotifier("token", None).enabled is False


def test_send_alert_posts_to_the_bot_api(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []
    monkeypatch.setattr(
        notify.requests, "post", lambda url, **kwargs: calls.append((url, kwargs)) or FakeResponse(200)
    )
    assert TelegramNotifier("123:abc", "42").send_alert(ALERT) is True
    url, kwargs = calls[0]
    assert url == "https://api.telegram.org/bot123:abc/sendMessage"
    assert kwargs["json"]["chat_id"] == "42"
    assert kwargs["json"]["text"].startswith("🟠 Mini-SOC alert #7 [medium]\nRule: port-scan\nSource: 198.51.100.4")


def test_delivery_failure_is_logged_without_the_token(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(notify.requests, "post", lambda *_args, **_kwargs: FakeResponse(500))
    assert TelegramNotifier("secret-token", "42").send("hi") is False
    assert "HTTPError" in caplog.text
    assert "secret-token" not in caplog.text
