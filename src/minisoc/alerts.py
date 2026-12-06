from flask import Blueprint, abort, jsonify
lazy from flask.typing import ResponseReturnValue

from minisoc.auth import audit
from minisoc.db import get_db
from minisoc.storage import ALERT_STATUSES, SEVERITIES, AlertStore
from minisoc.web import choice_arg, json_object

bp = Blueprint("alerts", __name__, url_prefix="/api/alerts")


@bp.get("")
def list_alerts() -> ResponseReturnValue:
    status, severity = choice_arg("status", ALERT_STATUSES), choice_arg("severity", SEVERITIES)
    return jsonify(AlertStore(get_db()).list_alerts(status, severity))


@bp.get("/<int:alert_id>")
def get_alert(alert_id: int) -> ResponseReturnValue:
    alert = AlertStore(get_db()).get(alert_id)
    if alert is None:
        abort(404, f"Alert {alert_id} not found")
    return jsonify(alert)


@bp.put("/<int:alert_id>")
def update_alert(alert_id: int) -> ResponseReturnValue:
    status = json_object().get("status")
    if status not in ALERT_STATUSES:
        abort(400, f"status must be one of: {', '.join(ALERT_STATUSES)}")
    alert = AlertStore(get_db()).set_status(alert_id, status)
    if alert is None:
        abort(404, f"Alert {alert_id} not found")
    audit("alert.update", f"{alert_id} -> {status}")
    return jsonify(alert)
