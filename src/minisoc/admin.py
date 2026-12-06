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


def save_user(username: str) -> dict[str, object]:
    data = json_object()
    password, role = text_field(data, "password", 128), data.get("role", "analyst")
    if len(password) < MIN_PASSWORD_LENGTH:
        abort(400, f"password must have at least {MIN_PASSWORD_LENGTH} characters")
    if role not in ROLES:
        abort(400, f"role must be one of: {', '.join(ROLES)}")
    users = UserStore(get_db())
    current = users.get(username)
    if current and current["role"] == "admin" and role != "admin" and users.count_admins() == 1:
        abort(409, "Cannot demote the last admin")
    users.save(username, password, role)
    return users.get(username) or {}


@bp.get("/users")
def list_users() -> ResponseReturnValue:
    return jsonify(UserStore(get_db()).list_users())


@bp.post("/users")
def create_user() -> ResponseReturnValue:
    username = text_field(json_object(), "username", 64)
    if UserStore(get_db()).get(username):
        abort(409, f"User {username} already exists")
    user = save_user(username)
    audit("user.create", f"{username} ({user['role']})")
    return jsonify(user), 201


@bp.put("/users/<username>")
def update_user(username: str) -> ResponseReturnValue:
    if not UserStore(get_db()).get(username):
        abort(404, f"User {username} not found")
    user = save_user(username)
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
    key = SensorStore(get_db()).save(name)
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
