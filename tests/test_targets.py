import threading
from http import HTTPStatus
from typing import Any
lazy import socket

import pytest
lazy from flask import Flask
lazy from flask.testing import FlaskClient

from tests.conftest import ADMIN, ANALYST, free_port

TARGET = {"name": "lab server", "host": "127.0.0.1", "ports": "22"}


def create_target(client: FlaskClient, **overrides: str) -> Any:  # noqa: ANN401
    response = client.post("/api/targets", json=TARGET | overrides, auth=ADMIN)
    assert response.status_code == HTTPStatus.CREATED, response.json
    return response.json


def accept_forever(server: socket.socket, banner: bytes) -> None:
    def run() -> None:
        while True:
            try:
                connection, _ = server.accept()
            except OSError:
                return
            with connection:
                connection.sendall(banner)

    threading.Thread(target=run, daemon=True).start()


def test_target_crud(client: FlaskClient) -> None:
    created = create_target(client, ports="443,80,22-23,24")
    assert created["ports"] == "22-24,80,443"
    assert created["created_by"] == "admin"

    location = f"/api/targets/{created['id']}"
    assert client.get(location, auth=ANALYST).json == created
    assert client.get("/api/targets", auth=ANALYST).json == [created]

    updated = client.put(location, json=TARGET | {"name": "renamed"}, auth=ADMIN).json
    assert updated["name"] == "renamed"
    assert client.delete(location, auth=ADMIN).status_code == HTTPStatus.NO_CONTENT
    assert client.get(location, auth=ANALYST).status_code == HTTPStatus.NOT_FOUND


def test_delete_all_targets(client: FlaskClient) -> None:
    create_target(client)
    create_target(client, name="second")
    assert client.delete("/api/targets", auth=ADMIN).status_code == HTTPStatus.NO_CONTENT
    assert client.get("/api/targets", auth=ADMIN).json == []


@pytest.mark.parametrize(
    ("overrides", "status"),
    [
        ({"ports": "http"}, HTTPStatus.BAD_REQUEST),
        ({"name": ""}, HTTPStatus.BAD_REQUEST),
        ({"host": "8.8.8.8"}, HTTPStatus.FORBIDDEN),
        ({"host": "no-such-host.invalid"}, HTTPStatus.FORBIDDEN),
    ],
)
def test_target_validation(client: FlaskClient, overrides: dict[str, str], status: HTTPStatus) -> None:
    assert client.post("/api/targets", json=TARGET | overrides, auth=ADMIN).status_code == status


def test_missing_target_is_not_found(client: FlaskClient) -> None:
    assert client.put("/api/targets/5", json=TARGET, auth=ADMIN).status_code == HTTPStatus.NOT_FOUND
    assert client.delete("/api/targets/5", auth=ADMIN).status_code == HTTPStatus.NOT_FOUND
    assert client.post("/api/targets/5/scans", auth=ANALYST).status_code == HTTPStatus.NOT_FOUND
    assert client.get("/api/targets/5/scans", auth=ANALYST).status_code == HTTPStatus.NOT_FOUND
    assert client.get("/api/scans/5", auth=ANALYST).status_code == HTTPStatus.NOT_FOUND


def test_scan_finds_open_ports_and_alerts_on_new_ones(client: FlaskClient, listener: socket.socket) -> None:
    open_port, closed_port = listener.getsockname()[1], free_port()
    accept_forever(listener, b"SSH-2.0-test\r\n")
    target = create_target(client, ports=str(closed_port))

    first = client.post(f"/api/targets/{target['id']}/scans", auth=ANALYST)
    assert first.status_code == HTTPStatus.ACCEPTED
    assert first.json["status"] == "done"
    assert first.json["open_ports"] == []

    client.put(f"/api/targets/{target['id']}", json=TARGET | {"ports": f"{open_port},{closed_port}"}, auth=ADMIN)
    second = client.post(f"/api/targets/{target['id']}/scans", auth=ANALYST).json
    scan = client.get(f"/api/scans/{second['id']}", auth=ANALYST).json
    assert scan["open_ports"] == [{"port": open_port, "banner": "SSH-2.0-test"}]
    assert scan["diff"] == {"previous_scan": first.json["id"], "opened": [open_port], "closed": []}

    alerts = client.get("/api/alerts", auth=ANALYST).json
    assert [(alert["rule"], alert["source"]) for alert in alerts] == [("new-open-port", "127.0.0.1")]
    assert len(client.get(f"/api/targets/{target['id']}/scans", auth=ANALYST).json) == 2
    assert len(client.get("/api/scans", auth=ANALYST).json) == 2
    assert client.get(f"/api/scans/{first.json['id']}", auth=ANALYST).json["diff"] is None


def test_scan_fails_when_the_target_is_no_longer_allowed(app: Flask, client: FlaskClient) -> None:
    target = create_target(client)
    app.extensions["scan_runner"].networks = []
    scan = client.post(f"/api/targets/{target['id']}/scans", auth=ANALYST).json
    assert scan["status"] == "failed"
    assert "outside the allowed networks" in scan["error"]


def test_runner_ignores_missing_scans_and_runs_in_background(app: Flask, client: FlaskClient) -> None:
    runner = app.extensions["scan_runner"]
    runner.run(404)

    target = create_target(client, ports=str(free_port()))
    runner.synchronous = False
    scan_id = client.post(f"/api/targets/{target['id']}/scans", auth=ANALYST).json["id"]
    runner.executor.shutdown(wait=True)
    assert client.get(f"/api/scans/{scan_id}", auth=ANALYST).json["status"] == "done"
