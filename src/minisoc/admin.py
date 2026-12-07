"""Administration: users, honeypot sensors and the audit log."""

from flask import Blueprint, abort, g, jsonify, request
lazy from flask.typing import ResponseReturnValue

from minisoc.auth import admin_required, audit
from minisoc.db import get_db
from minisoc.storage import ROLES, AuditLog, SensorStore, UserStore
from minisoc.web import json_object, pagination, text_field

MIN_PASSWORD_LENGTH = 12

bp = Blueprint("admin", __name__, url_prefix="/api")
bp.before_request(admin_required(lambda: None))


def password_field(data: dict[str, object]) -> str:
    password = text_field(data, "password", 128)
    if len(password) < MIN_PASSWORD_LENGTH:
        abort(400, f"password must have at least {MIN_PASSWORD_LENGTH} characters")
    return password


def role_field(data: dict[str, object]) -> str | None:
    role = data.get("role")
    if role is None:
        return None
    if role not in ROLES:
        abort(400, f"role must be one of: {', '.join(ROLES)}")
    return str(role)


@bp.get("/users")
def list_users() -> ResponseReturnValue:
    return jsonify(UserStore(get_db()).list_users())


@bp.post("/users")
def create_user() -> ResponseReturnValue:
    data = json_object()
    username = text_field(data, "username", 64)
    users = UserStore(get_db())
    if users.get(username):
        abort(409, f"User {username} already exists")
    users.save(username, password_field(data), role_field(data) or "analyst")
    user = users.get(username) or {}
    audit("user.create", f"{username} ({user['role']})")
    return jsonify(user), 201


@bp.put("/users/<username>")
def update_user(username: str) -> ResponseReturnValue:
    users = UserStore(get_db())
    current = users.get(username)
    if current is None:
        abort(404, f"User {username} not found")
    # Both fields are optional: a missing role keeps the current one, a missing password keeps the old password.
    data = json_object()
    password = password_field(data) if "password" in data else None
    role = role_field(data)
    if password is None and role is None:
        abort(400, "Give a new password, a new role or both")
    if current["role"] == "admin" and role not in {None, "admin"} and users.count_admins() == 1:
        abort(409, "Cannot demote the last admin")
    users.update(username, password=password, role=role)
    user = users.get(username) or {}
    audit("user.update", f"{username} ({user['role']})")
    return jsonify(user)


@bp.delete("/users/<username>")
def delete_user(username: str) -> ResponseReturnValue:
    if username == g.user["username"]:
        abort(409, "You cannot delete yourself")
    if not UserStore(get_db()).delete(username):
        abort(404, f"User {username} not found")
    audit("user.delete", username)
    return "", 204


@bp.get("/sensors")
def list_sensors() -> ResponseReturnValue:
    return jsonify(SensorStore(get_db()).list_sensors())


@bp.post("/sensors")
def create_sensor() -> ResponseReturnValue:
    name = text_field(json_object(), "name", 64)
    key = SensorStore(get_db()).create(name)
    if key is None:
        # Posting an existing name used to rotate its key silently; rotation is the add-sensor CLI command.
        abort(409, f"Sensor {name} already exists")
    audit("sensor.save", name)
    # The key is shown only here; the database keeps its hash.
    return jsonify({"name": name, "key": key}), 201


@bp.delete("/sensors/<name>")
def delete_sensor(name: str) -> ResponseReturnValue:
    if not SensorStore(get_db()).delete(name):
        abort(404, f"Sensor {name} not found")
    audit("sensor.delete", name)
    return "", 204


@bp.get("/audit")
def list_audit() -> ResponseReturnValue:
    limit, offset = pagination()
    return jsonify(AuditLog(get_db()).list_entries(request.args.get("username"), limit, offset))
