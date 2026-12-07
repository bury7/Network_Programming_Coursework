"""Administration: users, honeypot sensors and the audit log. Every route here needs the admin role."""

from flask import Blueprint, abort, g, jsonify, request
lazy from flask.typing import ResponseReturnValue

from minisoc.auth import audit, require_admin
from minisoc.services import services
from minisoc.storage import Role
from minisoc.validation import ValidationError, text_field
from minisoc.web import json_object, pagination

MIN_PASSWORD_LENGTH = 12

bp = Blueprint("admin", __name__, url_prefix="/api")
bp.before_request(require_admin)


def password_field(data: dict[str, object]) -> str:
    password = text_field(data, "password", 128)
    if len(password) < MIN_PASSWORD_LENGTH:
        msg = f"password must have at least {MIN_PASSWORD_LENGTH} characters"
        raise ValidationError(msg)
    return password


def role_field(data: dict[str, object]) -> Role | None:
    role = data.get("role")
    if role is None:
        return None
    if role not in Role:
        msg = f"role must be one of: {', '.join(Role)}"
        raise ValidationError(msg)
    return Role(role)


@bp.get("/users")
def list_users() -> ResponseReturnValue:
    return jsonify(services().users.list_users())


@bp.post("/users")
def create_user() -> ResponseReturnValue:
    data = json_object()
    username = text_field(data, "username", 64)
    users = services().users
    if users.get(username):
        abort(409, f"User {username} already exists")
    password, role = password_field(data), role_field(data) or Role.ANALYST
    users.save(username, password, role)
    audit("user.create", f"{username} ({role})")
    return jsonify(users.get(username)), 201


@bp.put("/users/<username>")
def update_user(username: str) -> ResponseReturnValue:
    users = services().users
    current = users.get(username)
    if current is None:
        abort(404, f"User {username} not found")
    # Both fields are optional: a missing role keeps the current one, a missing password keeps the old password.
    data = json_object()
    password = password_field(data) if "password" in data else None
    role = role_field(data)
    if password is None and role is None:
        abort(400, "Give a new password, a new role or both")
    if current.role == Role.ADMIN and role not in {None, Role.ADMIN} and users.count_admins() == 1:
        abort(409, "Cannot demote the last admin")
    users.update(username, password=password, role=role)
    audit("user.update", f"{username} ({role or current.role})")
    return jsonify(users.get(username))


@bp.delete("/users/<username>")
def delete_user(username: str) -> ResponseReturnValue:
    if username == g.user.username:
        abort(409, "You cannot delete yourself")
    if not services().users.delete(username):
        abort(404, f"User {username} not found")
    audit("user.delete", username)
    return "", 204


@bp.get("/sensors")
def list_sensors() -> ResponseReturnValue:
    return jsonify(services().sensors.list_sensors())


@bp.post("/sensors")
def create_sensor() -> ResponseReturnValue:
    name = text_field(json_object(), "name", 64)
    key = services().sensors.create(name)
    if key is None:
        # Posting an existing name used to rotate its key silently; rotation is the add-sensor CLI command.
        abort(409, f"Sensor {name} already exists")
    audit("sensor.save", name)
    # The key is shown only here; the database keeps its hash.
    return jsonify({"name": name, "key": key}), 201


@bp.delete("/sensors/<name>")
def delete_sensor(name: str) -> ResponseReturnValue:
    if not services().sensors.delete(name):
        abort(404, f"Sensor {name} not found")
    audit("sensor.delete", name)
    return "", 204


@bp.get("/audit")
def list_audit() -> ResponseReturnValue:
    limit, offset = pagination()
    return jsonify(services().audit_log.list_entries(request.args.get("username"), limit, offset))
