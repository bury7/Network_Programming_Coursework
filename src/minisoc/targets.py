"""Scan targets (the REST resource from Lab 3)."""

from flask import Blueprint, abort, g, jsonify, url_for
lazy from flask.typing import ResponseReturnValue

from minisoc.auth import admin_required, audit
from minisoc.scanner import ScanNotAllowedError
from minisoc.services import services
from minisoc.storage import NewTarget, Target
from minisoc.web import json_object

bp = Blueprint("targets", __name__, url_prefix="/api/targets")


def parse_target() -> NewTarget:
    target = NewTarget.from_json(json_object())
    try:
        services().components.scanner.allowed_address(target.host)
    except ScanNotAllowedError as error:
        abort(403, str(error))
    return target


def find_target(target_id: int) -> Target:
    target = services().targets.get(target_id)
    if target is None:
        abort(404, f"Target {target_id} not found")
    return target


@bp.get("")
def list_targets() -> ResponseReturnValue:
    return jsonify(services().targets.list_targets())


@bp.post("")
@admin_required
def create_target() -> ResponseReturnValue:
    target = services().targets.add(parse_target(), g.user.username)
    audit("target.create", f"{target.id} {target.host}")
    return jsonify(target), 201, {"Location": url_for("targets.get_target", target_id=target.id)}


@bp.delete("")
@admin_required
def delete_targets() -> ResponseReturnValue:
    deleted = services().targets.clear()
    audit("target.delete_all", f"{deleted} targets")
    return "", 204


@bp.get("/<int:target_id>")
def get_target(target_id: int) -> ResponseReturnValue:
    return jsonify(find_target(target_id))


@bp.put("/<int:target_id>")
@admin_required
def update_target(target_id: int) -> ResponseReturnValue:
    target = services().targets.update(target_id, parse_target())
    if target is None:
        abort(404, f"Target {target_id} not found")
    audit("target.update", f"{target_id} {target.host}")
    return jsonify(target)


@bp.delete("/<int:target_id>")
@admin_required
def delete_target(target_id: int) -> ResponseReturnValue:
    if not services().targets.delete(target_id):
        abort(404, f"Target {target_id} not found")
    audit("target.delete", str(target_id))
    return "", 204
