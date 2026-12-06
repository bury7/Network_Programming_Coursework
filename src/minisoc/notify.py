"""Alert delivery to a Telegram chat through the Bot API."""

import logging

import requests

API_URL = "https://api.telegram.org/bot{token}/sendMessage"
SEVERITY_ICONS = {"low": "🟢", "medium": "🟠", "high": "🔴"}

logger = logging.getLogger(__name__)


class TelegramNotifier:
    def __init__(self, token: str | None, chat_id: str | None, timeout: float = 5) -> None:
        self.token = token
        self.chat_id = chat_id
        self.timeout = timeout

    @property
    def enabled(self) -> bool:
        return bool(self.token and self.chat_id)

    def send(self, text: str) -> bool:
        """Send a message; a delivery failure is logged and never breaks the caller."""
        if not self.enabled:
            return False
        try:
            response = requests.post(
                API_URL.format(token=self.token),
                json={"chat_id": self.chat_id, "text": text},
                timeout=self.timeout,
            )
            response.raise_for_status()
        except requests.RequestException as error:
            # The token is part of the URL, so log only the error type.
            logger.warning("Telegram delivery failed: %s", type(error).__name__)
            return False
        return True

    def send_alert(self, alert: dict[str, object]) -> bool:
        icon = SEVERITY_ICONS.get(str(alert["severity"]), "")
        return self.send(
            f"{icon} Mini-SOC alert #{alert['id']} [{alert['severity']}]\n"
            f"Rule: {alert['rule']}\nSource: {alert['source']}\n{alert['message']}"
        )
