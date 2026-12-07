from datetime import UTC, datetime, timedelta
from http import HTTPStatus
lazy from pathlib import Path

import pytest
lazy from flask.testing import FlaskClient

from minisoc import create_app
from minisoc.storage import IpInfo
from tests.conftest import ADMIN, ANALYST, RecordingNotifier, app_config, event, ingest


def test_ingest_needs_a_valid_sensor_key(client: FlaskClient) -> None:
    assert client.post("/api/events", json=event()).status_code == HTTPStatus.UNAUTHORIZED
    response = client.post("/api/events", json=event(), headers={"X-Sensor-Key": "wrong"})
    assert response.status_code == HTTPStatus.UNAUTHORIZED


@pytest.mark.parametrize(
    ("overrides", "error"),
    [
        ({"src_ip": "not-an-ip"}, "src_ip must be an IP address"),
        ({"src_ip": 7}, "src_ip must be a non-empty string of at most 45 characters"),
        ({"dst_port": 0}, "dst_port must be an integer from 1 to 65535"),
        ({"src_port": True}, "src_port must be an integer from 0 to 65535"),
        ({"service": ""}, "service must be a non-empty string of at most 32 characters"),
        ({"payload": 5}, "payload must be a string"),
    ],
)
def test_ingest_validates_the_event(client: FlaskClient, overrides: dict[str, object], error: str) -> None:
    response = client.post("/api/events", json=event(**overrides), headers={"X-Sensor-Key": "test-sensor-key"})
    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json == {"error": error}


def test_ingest_rejects_a_non_object_body(client: FlaskClient) -> None:
    response = client.post("/api/events", json=[1], headers={"X-Sensor-Key": "test-sensor-key"})
    assert response.json == {"error": "Expected a JSON object"}


def test_ingest_stores_the_event_and_truncates_the_payload(client: FlaskClient) -> None:
    created = ingest(client, payload="x" * 5000, src_ip="2001:db8::0001")["event"]
    assert created["sensor"] == "sensor-1"
    assert created["src_ip"] == "2001:db8::1"
    assert len(created["payload"]) == 2048
    assert client.get(f"/api/events/{created['id']}", auth=ANALYST).json == created


def test_repeated_hits_raise_one_bruteforce_alert(client: FlaskClient, notifier: RecordingNotifier) -> None:
    assert ingest(client)["alerts"] == []
    assert ingest(client)["alerts"] == []
    alerts = ingest(client)["alerts"]
    assert [(alert["rule"], alert["severity"]) for alert in alerts] == [("honeypot-bruteforce", "high")]
    assert "3 connections to ssh port 2222" in alerts[0]["message"]
    assert ingest(client)["alerts"] == []
    assert [alert.id for alert in notifier.alerts] == [alerts[0]["id"]]


def test_hits_on_many_ports_raise_a_port_scan_alert(client: FlaskClient) -> None:
    ingest(client, dst_port=21, service="ftp")
    ingest(client, dst_port=23, service="telnet")
    alerts = ingest(client, dst_port=25, service="smtp")["alerts"]
    assert [alert["rule"] for alert in alerts] == ["port-scan"]


def test_a_closed_alert_can_fire_again(client: FlaskClient) -> None:
    for _ in range(3):
        alerts = ingest(client)["alerts"]
    client.put(f"/api/alerts/{alerts[0]['id']}", json={"status": "closed"}, auth=ANALYST)
    assert [alert["rule"] for alert in ingest(client)["alerts"]] == ["honeypot-bruteforce"]


def test_list_events_filters_and_paginates(client: FlaskClient) -> None:
    first = ingest(client, src_ip="198.51.100.1")["event"]
    ingest(client, src_ip="198.51.100.2", dst_port=8081, service="http")
    ingest(client, src_ip="198.51.100.2")

    assert len(client.get("/api/events", auth=ANALYST).json) == 3
    assert [e["id"] for e in client.get("/api/events?src_ip=198.51.100.1", auth=ANALYST).json] == [first["id"]]
    assert len(client.get("/api/events?dst_port=8081&sensor=sensor-1", auth=ANALYST).json) == 1
    assert len(client.get("/api/events?limit=2&offset=2", auth=ANALYST).json) == 1

    future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    assert client.get("/api/events", query_string={"since": future}, auth=ANALYST).json == []
    past = (datetime.now(UTC) - timedelta(hours=1)).replace(tzinfo=None).isoformat()
    assert len(client.get("/api/events", query_string={"since": past}, auth=ANALYST).json) == 3


@pytest.mark.parametrize(
    "query",
    ["since=yesterday", "limit=0", "limit=501", "offset=-1", "limit=ten", "offset=x", "dst_port=ssh", "dst_port=0"],
)
def test_list_events_rejects_bad_parameters(client: FlaskClient, query: str) -> None:
    assert client.get(f"/api/events?{query}", auth=ANALYST).status_code == HTTPStatus.BAD_REQUEST


class FakeIntel:
    def lookup(self, ip: str, _cache: object) -> IpInfo:
        return IpInfo(ip, "Testland", "AS1", "Test ISP")


def test_get_event_adds_intel_only_when_enabled(tmp_path: Path, client: FlaskClient) -> None:
    created = ingest(client)["event"]
    assert "intel" not in client.get(f"/api/events/{created['id']}", auth=ANALYST).json

    app = create_app(app_config(tmp_path, INTEL_ENABLED=True), intel=FakeIntel())
    response = app.test_client().get(f"/api/events/{created['id']}", auth=ADMIN)
    assert response.json["intel"] == {"ip": "203.0.113.7", "country": "Testland", "asn": "AS1", "isp": "Test ISP"}


def test_missing_event_is_not_found(client: FlaskClient) -> None:
    assert client.get("/api/events/99", auth=ANALYST).status_code == HTTPStatus.NOT_FOUND
    assert client.delete("/api/events/99", auth=ADMIN).status_code == HTTPStatus.NOT_FOUND


def test_only_admin_deletes_events(client: FlaskClient) -> None:
    created = ingest(client)["event"]
    assert client.delete(f"/api/events/{created['id']}", auth=ANALYST).status_code == HTTPStatus.FORBIDDEN
    assert client.delete(f"/api/events/{created['id']}", auth=ADMIN).status_code == HTTPStatus.NO_CONTENT
    assert client.get(f"/api/events/{created['id']}", auth=ADMIN).status_code == HTTPStatus.NOT_FOUND
    audit = client.get("/api/audit?username=admin", auth=ADMIN).json
    assert audit[0]["action"] == "event.delete"
