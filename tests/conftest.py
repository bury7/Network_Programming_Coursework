import socket
from contextlib import closing
from typing import Any
lazy from collections.abc import Iterator
lazy from pathlib import Path

import pytest
lazy from flask import Flask
lazy from flask.testing import FlaskClient

from minisoc import create_app
from minisoc.storage import Alert, Role, UserStore, connect
lazy from minisoc.storage import Connection

ADMIN = ("admin", "admin-secret-1")
ANALYST = ("analyst", "analyst-secret-1")
SENSOR_KEY = "test-sensor-key"


class RecordingNotifier:
    """Keeps the alerts it is asked to send, instead of calling Telegram."""

    def __init__(self) -> None:
        self.alerts: list[Alert] = []

    def send_alert(self, alert: Alert) -> None:
        self.alerts.append(alert)


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def app_config(tmp_path: Path, **overrides: object) -> dict[str, object]:
    return {
        "TESTING": True,
        "DATABASE": str(tmp_path / "test.db"),
        "ADMIN_USERNAME": ADMIN[0],
        "ADMIN_PASSWORD": ADMIN[1],
        "SENSOR_NAME": "sensor-1",
        "SENSOR_KEY": SENSOR_KEY,
        "SCAN_SYNC": True,
        "SCAN_TIMEOUT": 0.3,
        "LOGIN_MAX_FAILURES": 3,
        "BRUTEFORCE_HITS": 3,
        "PORTSCAN_PORTS": 3,
    } | overrides


@pytest.fixture
def listener() -> Iterator[socket.socket]:
    """A local TCP server that accepts connections and sends a banner, for scanner tests."""
    server = socket.create_server(("127.0.0.1", 0))
    server.settimeout(5)
    yield server
    server.close()


@pytest.fixture
def notifier() -> RecordingNotifier:
    return RecordingNotifier()


@pytest.fixture
def app(tmp_path: Path, notifier: RecordingNotifier) -> Flask:
    app = create_app(app_config(tmp_path), notifier=notifier)
    with database(app) as connection:
        UserStore(connection).save(*ANALYST, role=Role.ANALYST)
    return app


@pytest.fixture
def client(app: Flask) -> FlaskClient:
    return app.test_client()


def database(app: Flask) -> closing[Connection]:
    """A connection to the app's database, for checking what the API stored."""
    return closing(connect(app.extensions["minisoc"].settings.database))


def event(**overrides: object) -> dict[str, object]:
    return {
        "src_ip": "203.0.113.7",
        "src_port": 40000,
        "dst_port": 2222,
        "service": "ssh",
        "payload": "hi",
    } | overrides


def ingest(client: FlaskClient, **overrides: object) -> Any:  # noqa: ANN401
    response = client.post("/api/events", json=event(**overrides), headers={"X-Sensor-Key": SENSOR_KEY})
    assert response.status_code == 201, response.json
    return response.json
