from http import HTTPStatus
from importlib.metadata import version

import pytest
lazy from flask import Flask
lazy from flask.testing import FlaskClient

from minisoc.storage import AlertStore, AuditLog, SensorStore
from tests.conftest import ADMIN, ANALYST, RecordingNotifier, database


def test_request_without_credentials_is_rejected(client: FlaskClient) -> None:
    response = client.get("/")
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.headers["WWW-Authenticate"] == "Basic realm=Mini-SOC"
    assert response.json == {"error": "Valid username and password are required"}


def test_wrong_password_and_unknown_user_are_rejected(client: FlaskClient) -> None:
    assert client.get("/", auth=(ADMIN[0], "wrong")).status_code == HTTPStatus.UNAUTHORIZED
    assert client.get("/", auth=("nobody", ADMIN[1])).status_code == HTTPStatus.UNAUTHORIZED


def test_valid_credentials_return_service_info(client: FlaskClient) -> None:
    response = client.get("/", auth=ANALYST)
    assert response.status_code == HTTPStatus.OK
    assert response.json["service"] == "Mini-SOC"
    assert response.json["version"] == version("minisoc")
    assert response.json["user"] == {"username": "analyst", "role": "analyst"}


def test_health_needs_no_credentials(client: FlaskClient) -> None:
    assert client.get("/health").json == {"status": "ok"}


def test_repeated_failures_lock_the_address_and_raise_an_alert(
    app: Flask, client: FlaskClient, notifier: RecordingNotifier
) -> None:
    for _ in range(3):
        assert client.get("/", auth=(ADMIN[0], "guess")).status_code == HTTPStatus.UNAUTHORIZED

    locked = client.get("/", auth=ADMIN)
    assert locked.status_code == HTTPStatus.TOO_MANY_REQUESTS
    assert locked.headers["Retry-After"] == "900"

    with database(app) as connection:
        alerts = AlertStore(connection).list_alerts(None, None)
        audit = AuditLog(connection).list_entries(None, 10, 0)
    assert [(alert.rule, alert.source) for alert in alerts] == [("api-bruteforce", "127.0.0.1")]
    assert notifier.alerts == alerts
    assert {entry.action for entry in audit} == {"login.failed"}


def test_successful_login_does_not_reset_the_failure_count(client: FlaskClient) -> None:
    # Otherwise an attacker who knows one password could guess others from the same address without limit.
    for _ in range(2):
        client.get("/", auth=(ADMIN[0], "guess"))
    assert client.get("/", auth=ANALYST).status_code == HTTPStatus.OK
    client.get("/", auth=(ADMIN[0], "guess"))
    assert client.get("/", auth=ADMIN).status_code == HTTPStatus.TOO_MANY_REQUESTS


def test_analyst_cannot_use_admin_endpoints(client: FlaskClient) -> None:
    assert client.get("/api/users", auth=ANALYST).status_code == HTTPStatus.FORBIDDEN
    assert client.post("/api/targets", json={}, auth=ANALYST).status_code == HTTPStatus.FORBIDDEN
    assert client.get("/api/users", auth=ADMIN).status_code == HTTPStatus.OK


def test_cli_commands_create_users_and_sensors(app: Flask, client: FlaskClient) -> None:
    runner = app.test_cli_runner()
    result = runner.invoke(args=["add-user", "bob", "--role", "admin", "--password", "bob-password-1"])
    assert "User bob saved with role admin." in result.output
    assert client.get("/api/users", auth=("bob", "bob-password-1")).status_code == HTTPStatus.OK

    output = runner.invoke(args=["add-sensor", "edge"]).output
    key = output.rsplit(": ", 1)[1].strip()
    response = client.post("/api/events", json={}, headers={"X-Sensor-Key": key})
    assert response.status_code == HTTPStatus.BAD_REQUEST


def test_a_sensor_key_used_by_another_sensor_is_refused(app: Flask) -> None:
    with database(app) as connection:
        sensors = SensorStore(connection)
        sensors.save("other", "shared-key")
        with pytest.raises(ValueError, match="already used by another sensor"):
            sensors.save("sensor-1", "shared-key")
