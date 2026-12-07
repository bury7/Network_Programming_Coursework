"""Alerts raised by the detection rules, the login lockout and the scanner, and their triage status."""

from flask import Blueprint, abort, jsonify
lazy from flask.typing import ResponseReturnValue

from minisoc.auth import audit
from minisoc.services import services
from minisoc.storage import AlertStatus, IntegrityError, Severity
from minisoc.web import choice_arg, json_object

bp = Blueprint("alerts", __name__, url_prefix="/api/alerts")


@bp.get("")
def list_alerts() -> ResponseReturnValue:
    status, severity = choice_arg("status", AlertStatus), choice_arg("severity", Severity)
    return jsonify(services().alerts.list_alerts(status, severity))


@bp.get("/<int:alert_id>")
def get_alert(alert_id: int) -> ResponseReturnValue:
    alert = services().alerts.get(alert_id)
    if alert is None:
        abort(404, f"Alert {alert_id} not found")
    return jsonify(alert)


@bp.put("/<int:alert_id>")
def update_alert(alert_id: int) -> ResponseReturnValue:
    status = json_object().get("status")
    if status not in AlertStatus:
        abort(400, f"status must be one of: {', '.join(AlertStatus)}")
    try:
        alert = services().alerts.set_status(alert_id, AlertStatus(status))
    except IntegrityError:
        abort(409, "Another alert for the same rule and source is already open")
    if alert is None:
        abort(404, f"Alert {alert_id} not found")
    audit("alert.update", f"{alert_id} -> {status}")
    return jsonify(alert)
