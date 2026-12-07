"""Scan targets (the REST resource from Lab 3) and the scans run against them."""

from flask import Blueprint, abort, current_app, g, jsonify, url_for
lazy from flask.typing import ResponseReturnValue

from minisoc import scanner
from minisoc.auth import admin_required, audit
from minisoc.config import settings
from minisoc.db import get_db
from minisoc.scans import diff
from minisoc.storage import NewTarget, ScanStore, TargetStore
from minisoc.web import json_object, text_field

bp = Blueprint("targets", __name__, url_prefix="/api")


def parse_target(data: dict[str, object]) -> NewTarget:
    host = text_field(data, "host", 253)
    ports = text_field(data, "ports", 500)
    try:
        ports = scanner.format_ports(scanner.parse_ports(ports))
    except ValueError as error:
        abort(400, f"ports: {error}")
    try:
        scanner.allowed_address(host, scanner.parse_networks(settings().allowed_scan_networks))
    except scanner.ScanNotAllowedError as error:
        abort(403, str(error))
    return {"name": text_field(data, "name"), "host": host, "ports": ports}


def find_target(target_id: int) -> dict[str, object]:
    target = TargetStore(get_db()).get(target_id)
    if target is None:
        abort(404, f"Target {target_id} not found")
    return target


@bp.get("/targets")
def list_targets() -> ResponseReturnValue:
    return jsonify(TargetStore(get_db()).list_targets())


@bp.post("/targets")
@admin_required
def create_target() -> ResponseReturnValue:
    target = TargetStore(get_db()).add(parse_target(json_object()), g.user["username"])
    audit("target.create", f"{target['id']} {target['host']}")
    return jsonify(target), 201, {"Location": url_for("targets.get_target", target_id=target["id"])}


@bp.delete("/targets")
@admin_required
def delete_targets() -> ResponseReturnValue:
    deleted = TargetStore(get_db()).clear()
    audit("target.delete_all", f"{deleted} targets")
    return "", 204


@bp.get("/targets/<int:target_id>")
def get_target(target_id: int) -> ResponseReturnValue:
    return jsonify(find_target(target_id))


@bp.put("/targets/<int:target_id>")
@admin_required
def update_target(target_id: int) -> ResponseReturnValue:
    target = TargetStore(get_db()).update(target_id, parse_target(json_object()))
    if target is None:
        abort(404, f"Target {target_id} not found")
    audit("target.update", f"{target_id} {target['host']}")
    return jsonify(target)


@bp.delete("/targets/<int:target_id>")
@admin_required
def delete_target(target_id: int) -> ResponseReturnValue:
    if not TargetStore(get_db()).delete(target_id):
        abort(404, f"Target {target_id} not found")
    audit("target.delete", str(target_id))
    return "", 204


@bp.post("/targets/<int:target_id>/scans")
def start_scan(target_id: int) -> ResponseReturnValue:
    find_target(target_id)
    scan = ScanStore(get_db()).create(target_id, g.user["username"])
    audit("scan.start", f"{scan['id']} target {target_id}")
    current_app.extensions["scan_runner"].submit(scan["id"])
    return (
        jsonify(ScanStore(get_db()).get(scan["id"])),
        202,
        {"Location": url_for("targets.get_scan", scan_id=scan["id"])},
    )


@bp.get("/targets/<int:target_id>/scans")
def list_target_scans(target_id: int) -> ResponseReturnValue:
    find_target(target_id)
    return jsonify(ScanStore(get_db()).list_scans(target_id))


@bp.get("/scans")
def list_scans() -> ResponseReturnValue:
    return jsonify(ScanStore(get_db()).list_scans())


@bp.get("/scans/<int:scan_id>")
def get_scan(scan_id: int) -> ResponseReturnValue:
    scans = ScanStore(get_db())
    scan = scans.get(scan_id)
    if scan is None:
        abort(404, f"Scan {scan_id} not found")
    scan["diff"] = diff(scans, scan)
    return jsonify(scan)
