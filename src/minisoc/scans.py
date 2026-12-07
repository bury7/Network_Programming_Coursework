"""Scans of a target: started by any user, run in the background, compared with the previous scan."""

from dataclasses import asdict

from flask import Blueprint, abort, g, jsonify, url_for
lazy from flask.typing import ResponseReturnValue

from minisoc.auth import audit
from minisoc.runner import ScanDiff
from minisoc.services import services
from minisoc.targets import find_target
lazy from minisoc.storage import Scan

bp = Blueprint("scans", __name__, url_prefix="/api")


def with_ports(scan: Scan) -> dict[str, object]:
    return asdict(scan) | {"open_ports": services().scans.open_ports(scan.id)}


def find_scan(scan_id: int) -> Scan:
    scan = services().scans.get(scan_id)
    if scan is None:
        abort(404, f"Scan {scan_id} not found")
    return scan


@bp.post("/targets/<int:target_id>/scans")
def start_scan(target_id: int) -> ResponseReturnValue:
    find_target(target_id)
    scan = services().scans.create(target_id, g.user.username)
    audit("scan.start", f"{scan.id} target {target_id}")
    if not services().components.scan_runner.submit(scan.id):
        services().scans.fail(scan.id, "the scan queue is full")
        abort(503, "Too many scans are queued, try again later")
    return jsonify(with_ports(find_scan(scan.id))), 202, {"Location": url_for("scans.get_scan", scan_id=scan.id)}


@bp.get("/targets/<int:target_id>/scans")
def list_target_scans(target_id: int) -> ResponseReturnValue:
    find_target(target_id)
    return jsonify(services().scans.list_scans(target_id))


@bp.get("/scans")
def list_scans() -> ResponseReturnValue:
    return jsonify(services().scans.list_scans())


@bp.get("/scans/<int:scan_id>")
def get_scan(scan_id: int) -> ResponseReturnValue:
    scan = find_scan(scan_id)
    return jsonify(with_ports(scan) | {"diff": ScanDiff.of(services().scans, scan)})
