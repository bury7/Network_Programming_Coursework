"""Dashboard summary in JSON, XML or plain text, chosen by the Accept header (the Lab 2 negotiation)."""

from typing import Any
from xml.etree.ElementTree import Element, SubElement, tostring

from flask import Blueprint, Response, jsonify, request
lazy from flask.typing import ResponseReturnValue

from minisoc.services import services

type Row = dict[str, Any]

TOP = 5

bp = Blueprint("stats", __name__, url_prefix="/api")


def summary() -> Row:
    return {
        "events": services().events.summary(TOP),
        "alerts": services().alerts.counts(),
        "sensors": len(services().sensors.list_sensors()),
        "targets": len(services().targets.list_targets()),
    }


def to_xml(parent: Element, data: object) -> None:
    if isinstance(data, dict):
        for key, value in data.items():
            to_xml(SubElement(parent, key), value)
    elif isinstance(data, list):
        for value in data:
            to_xml(SubElement(parent, "item"), value)
    else:
        parent.text = str(data)


def to_text(data: Row) -> str:
    events, alerts = data["events"], data["alerts"]
    lines = [
        f"Events: {events['total']}",
        f"Alerts: {', '.join(f'{status} {count}' for status, count in alerts.items())}",
        f"Sensors: {data['sensors']}, targets: {data['targets']}",
        "Top sources:",
        *(f"  {row['src_ip']} - {row['events']}" for row in events["top_sources"]),
        "Top ports:",
        *(f"  {row['dst_port']}/{row['service']} - {row['events']}" for row in events["top_ports"]),
    ]
    return "\n".join(lines) + "\n"


@bp.get("/stats")
def stats() -> ResponseReturnValue:
    data = summary()
    match request.accept_mimetypes.best_match(["application/json", "application/xml", "text/plain"]):
        case "application/xml":
            root = Element("stats")
            to_xml(root, data)
            return Response(tostring(root, encoding="unicode", xml_declaration=True), mimetype="application/xml")
        case "text/plain":
            return Response(to_text(data), mimetype="text/plain")
        case _:
            return jsonify(data)
