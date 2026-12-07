from http import HTTPStatus

import pytest
lazy from flask.testing import FlaskClient

from tests.conftest import ADMIN, ANALYST

NEW_USER = {"username": "carol", "password": "carol-password", "role": "analyst"}


def test_user_crud(client: FlaskClient) -> None:
    created = client.post("/api/users", json=NEW_USER, auth=ADMIN)
    assert created.status_code == HTTPStatus.CREATED
    assert created.json["role"] == "analyst"
    assert "password_hash" not in created.json
    assert client.get("/", auth=("carol", "carol-password")).status_code == HTTPStatus.OK

    updated = client.put("/api/users/carol", json={"password": "carol-password-2", "role": "admin"}, auth=ADMIN)
    assert updated.json["role"] == "admin"
    assert {user["username"] for user in client.get("/api/users", auth=ADMIN).json} == {"admin", "analyst", "carol"}

    assert client.delete("/api/users/carol", auth=ADMIN).status_code == HTTPStatus.NO_CONTENT
    actions = [entry["action"] for entry in client.get("/api/audit", auth=ADMIN).json]
    assert actions[:3] == ["user.delete", "user.update", "user.create"]


@pytest.mark.parametrize(
    ("body", "error"),
    [
        (NEW_USER | {"password": "short"}, "password must have at least 12 characters"),
        (NEW_USER | {"role": "root"}, "role must be one of: admin, analyst"),
        (NEW_USER | {"username": ""}, "username must be a non-empty string of at most 64 characters"),
    ],
)
def test_user_validation(client: FlaskClient, body: dict[str, str], error: str) -> None:
    response = client.post("/api/users", json=body, auth=ADMIN)
    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json == {"error": error}


def test_update_keeps_the_fields_that_are_not_given(client: FlaskClient) -> None:
    client.post("/api/users", json=NEW_USER | {"role": "admin"}, auth=ADMIN)
    password_only = client.put("/api/users/carol", json={"password": "carol-password-2"}, auth=ADMIN)
    assert password_only.json["role"] == "admin"
    role_only = client.put("/api/users/carol", json={"role": "analyst"}, auth=ADMIN)
    assert role_only.json["role"] == "analyst"
    assert client.get("/", auth=("carol", "carol-password-2")).status_code == HTTPStatus.OK

    empty = client.put("/api/users/carol", json={}, auth=ADMIN)
    assert empty.status_code == HTTPStatus.BAD_REQUEST
    assert empty.json == {"error": "Give a new password, a new role or both"}
    short = client.put("/api/users/carol", json={"password": "short"}, auth=ADMIN)
    assert short.status_code == HTTPStatus.BAD_REQUEST


def test_user_conflicts(client: FlaskClient) -> None:
    assert client.post("/api/users", json=NEW_USER | {"username": "analyst"}, auth=ADMIN).status_code == 409
    demote = client.put("/api/users/admin", json={"password": ADMIN[1], "role": "analyst"}, auth=ADMIN)
    assert demote.status_code == HTTPStatus.CONFLICT
    assert client.delete("/api/users/admin", auth=ADMIN).status_code == HTTPStatus.CONFLICT


def test_missing_user_is_not_found(client: FlaskClient) -> None:
    assert client.put("/api/users/ghost", json=NEW_USER, auth=ADMIN).status_code == HTTPStatus.NOT_FOUND
    assert client.delete("/api/users/ghost", auth=ADMIN).status_code == HTTPStatus.NOT_FOUND


def test_sensor_keys_are_shown_once_and_can_be_revoked(client: FlaskClient) -> None:
    created = client.post("/api/sensors", json={"name": "dmz"}, auth=ADMIN).json
    event = {"src_ip": "192.0.2.1", "src_port": 1, "dst_port": 22, "service": "ssh"}
    assert client.post("/api/events", json=event, headers={"X-Sensor-Key": created["key"]}).status_code == 201

    sensors = client.get("/api/sensors", auth=ADMIN).json
    assert [sensor["name"] for sensor in sensors] == ["dmz", "sensor-1"]
    assert sensors[0]["last_seen"] is not None
    assert "key" not in sensors[0]

    assert client.delete("/api/sensors/dmz", auth=ADMIN).status_code == HTTPStatus.NO_CONTENT
    assert client.post("/api/events", json=event, headers={"X-Sensor-Key": created["key"]}).status_code == 401
    assert client.delete("/api/sensors/dmz", auth=ADMIN).status_code == HTTPStatus.NOT_FOUND


def test_posting_an_existing_sensor_does_not_rotate_its_key(client: FlaskClient) -> None:
    created = client.post("/api/sensors", json={"name": "dmz"}, auth=ADMIN).json
    again = client.post("/api/sensors", json={"name": "dmz"}, auth=ADMIN)
    assert again.status_code == HTTPStatus.CONFLICT
    assert again.json == {"error": "Sensor dmz already exists"}
    event = {"src_ip": "192.0.2.1", "src_port": 1, "dst_port": 22, "service": "ssh"}
    assert client.post("/api/events", json=event, headers={"X-Sensor-Key": created["key"]}).status_code == 201


def test_audit_is_admin_only(client: FlaskClient) -> None:
    assert client.get("/api/audit", auth=ANALYST).status_code == HTTPStatus.FORBIDDEN
