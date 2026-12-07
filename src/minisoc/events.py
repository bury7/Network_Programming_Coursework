"""Honeypot events: sensors post them, analysts read them."""

import ipaddress
from datetime import UTC, datetime

from flask import Blueprint, abort, current_app, jsonify, request
lazy from flask.typing import ResponseReturnValue

from minisoc import intel
from minisoc.auth import admin_required, audit
from minisoc.config import settings
from minisoc.db import get_db
from minisoc.detection import Thresholds, evaluate
from minisoc.storage import EventStore, NewEvent, SensorStore, timestamp
from minisoc.web import int_arg, int_field, json_object, pagination, text_field

MAX_PAYLOAD = 2048
MAX_PORT = 65535

bp = Blueprint("events", __name__, url_prefix="/api/events")


def parse_event(data: dict[str, object]) -> NewEvent:
    src_ip = text_field(data, "src_ip", 45)
    try:
        src_ip = str(ipaddress.ip_address(src_ip))
    except ValueError:
        abort(400, "src_ip must be an IP address")
    payload = data.get("payload", "")
    if not isinstance(payload, str):
        abort(400, "payload must be a string")
    return {
        "src_ip": src_ip,
        "src_port": int_field(data, "src_port", 0, MAX_PORT),
        "dst_port": int_field(data, "dst_port", 1, MAX_PORT),
        "service": text_field(data, "service", 32),
        "payload": payload[:MAX_PAYLOAD],
    }


def thresholds() -> Thresholds:
    config = settings()
    return Thresholds(config.bruteforce_hits, config.portscan_ports, config.detection_window)


@bp.post("")
def ingest() -> ResponseReturnValue:
    sensor = SensorStore(get_db()).authenticate(request.headers.get("X-Sensor-Key", ""))
    if sensor is None:
        abort(401, "A valid X-Sensor-Key header is required")
    event = EventStore(get_db()).add(sensor, parse_event(json_object()))
    alerts = evaluate(get_db(), current_app.extensions["notifier"], event, thresholds())
    return jsonify({"event": event, "alerts": alerts}), 201


@bp.get("")
def list_events() -> ResponseReturnValue:
    filters: dict[str, object] = {}
    for name in ("src_ip", "sensor"):
        if value := request.args.get(name):
            filters[name] = value
    port = int_arg("dst_port", None, 1, MAX_PORT, f"dst_port must be an integer from 1 to {MAX_PORT}")
    if port is not None:
        filters["dst_port"] = port
    if since := request.args.get("since"):
        try:
            moment = datetime.fromisoformat(since)
        except ValueError:
            abort(400, "since must be an ISO 8601 date or time")
        # Times without an offset are taken as UTC, the zone every stored timestamp uses.
        filters["since"] = timestamp(moment.astimezone(UTC) if moment.tzinfo else moment.replace(tzinfo=UTC))
    limit, offset = pagination()
    return jsonify(EventStore(get_db()).list_events(filters, limit, offset))


@bp.get("/<int:event_id>")
def get_event(event_id: int) -> ResponseReturnValue:
    event = EventStore(get_db()).get(event_id)
    if event is None:
        abort(404, f"Event {event_id} not found")
    if settings().intel_enabled:
        event["intel"] = intel.lookup(get_db(), event["src_ip"])
    return jsonify(event)


@bp.delete("/<int:event_id>")
@admin_required
def delete_event(event_id: int) -> ResponseReturnValue:
    if not EventStore(get_db()).delete(event_id):
        abort(404, f"Event {event_id} not found")
    audit("event.delete", str(event_id))
    return "", 204
