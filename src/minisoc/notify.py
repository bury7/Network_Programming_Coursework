"""Alert notifications: a Telegram chat through the Bot API, sent off the request path."""

import logging
from concurrent.futures import ThreadPoolExecutor
from typing import Protocol
lazy from concurrent.futures import Future

import requests

lazy from minisoc.storage import Alert

API_URL = "https://api.telegram.org/bot{token}/sendMessage"
SEVERITY_ICONS = {"low": "🟢", "medium": "🟠", "high": "🔴"}

logger = logging.getLogger(__name__)


class Notifier(Protocol):
    def send_alert(self, alert: Alert) -> None: ...


class NullNotifier:
    """Used when no chat is configured."""

    def send_alert(self, alert: Alert) -> None:
        pass


def format_alert(alert: Alert) -> str:
    icon = SEVERITY_ICONS.get(alert.severity, "")
    return (
        f"{icon} Mini-SOC alert #{alert.id} [{alert.severity}]\n"
        f"Rule: {alert.rule}\nSource: {alert.source}\n{alert.message}"
    )


class TelegramNotifier:
    def __init__(self, token: str, chat_id: str, session: requests.Session | None = None, timeout: float = 5) -> None:
        self.url = API_URL.format(token=token)
        self.chat_id = chat_id
        self.session = session or requests.Session()
        self.timeout = timeout

    def send(self, text: str) -> bool:
        """Send a message; a delivery failure is logged and never breaks the caller."""
        try:
            response = self.session.post(self.url, json={"chat_id": self.chat_id, "text": text}, timeout=self.timeout)
            response.raise_for_status()
        except requests.RequestException as error:
            # The token is part of the URL, so log only the error type.
            logger.warning("Telegram delivery failed: %s", type(error).__name__)
            return False
        return True

    def send_alert(self, alert: Alert) -> None:
        self.send(format_alert(alert))


class BackgroundNotifier:
    """Hands every alert to another notifier on a worker thread, so a slow chat API never delays a request."""

    def __init__(self, notifier: Notifier) -> None:
        self.notifier = notifier
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="notify")

    def send_alert(self, alert: Alert) -> None:
        self.executor.submit(self.notifier.send_alert, alert).add_done_callback(log_failure)

    def shutdown(self) -> None:
        self.executor.shutdown(wait=True)


def log_failure(future: Future[None]) -> None:
    if not future.cancelled() and (error := future.exception()) is not None:
        logger.error("Alert notification failed", exc_info=error)


def build_notifier(token: str | None, chat_id: str | None) -> Notifier:
    if not (token and chat_id):
        return NullNotifier()
    return BackgroundNotifier(TelegramNotifier(token, chat_id))
