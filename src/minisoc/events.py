"""Honeypot events: sensors post them, analysts read them."""

from dataclasses import asdict
from datetime import UTC, datetime

from flask import Blueprint, abort, jsonify, request
lazy from flask.typing import ResponseReturnValue

from minisoc.auth import admin_required, audit
from minisoc.services import services
from minisoc.storage import NewEvent, timestamp
from minisoc.validation import MAX_PORT
from minisoc.web import int_arg, json_object, pagination

bp = Blueprint("events", __name__, url_prefix="/api/events")


@bp.post("")
def ingest() -> ResponseReturnValue:
    sensor = services().sensors.authenticate(request.headers.get("X-Sensor-Key", ""))
    if sensor is None:
        abort(401, "A valid X-Sensor-Key header is required")
    event = services().events.add(sensor, NewEvent.from_json(json_object()))
    alerts = services().alert_service.evaluate(event, services().events, services().components.rules)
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
    return jsonify(services().events.list_events(filters, limit, offset))


@bp.get("/<int:event_id>")
def get_event(event_id: int) -> ResponseReturnValue:
    event = services().events.get(event_id)
    if event is None:
        abort(404, f"Event {event_id} not found")
    if not services().settings.intel_enabled:
        return jsonify(event)
    intel = services().components.intel.lookup(event.src_ip, services().intel_cache)
    return jsonify(asdict(event) | {"intel": intel})


@bp.delete("/<int:event_id>")
@admin_required
def delete_event(event_id: int) -> ResponseReturnValue:
    if not services().events.delete(event_id):
        abort(404, f"Event {event_id} not found")
    audit("event.delete", str(event_id))
    return "", 204
