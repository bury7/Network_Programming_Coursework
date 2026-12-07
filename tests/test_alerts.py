from http import HTTPStatus

lazy from flask.testing import FlaskClient

from tests.conftest import ANALYST, ingest


def make_alerts(client: FlaskClient) -> None:
    for port in (21, 22, 23):
        ingest(client, dst_port=port)
    for _ in range(2):
        ingest(client, dst_port=23)


def test_list_alerts_filters_by_status_and_severity(client: FlaskClient) -> None:
    make_alerts(client)
    assert len(client.get("/api/alerts", auth=ANALYST).json) == 2
    assert [a["rule"] for a in client.get("/api/alerts?severity=high", auth=ANALYST).json] == ["honeypot-bruteforce"]
    assert client.get("/api/alerts?status=closed", auth=ANALYST).json == []


def test_list_alerts_rejects_unknown_filters(client: FlaskClient) -> None:
    response = client.get("/api/alerts?status=solved", auth=ANALYST)
    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json == {"error": "status must be one of: open, acknowledged, closed"}


def test_alert_status_can_be_updated(client: FlaskClient) -> None:
    make_alerts(client)
    alert_id = client.get("/api/alerts", auth=ANALYST).json[0]["id"]
    response = client.put(f"/api/alerts/{alert_id}", json={"status": "acknowledged"}, auth=ANALYST)
    assert response.json["status"] == "acknowledged"
    assert client.get(f"/api/alerts/{alert_id}", auth=ANALYST).json["status"] == "acknowledged"


def test_alert_update_validates_status(client: FlaskClient) -> None:
    make_alerts(client)
    response = client.put("/api/alerts/1", json={"status": "gone"}, auth=ANALYST)
    assert response.status_code == HTTPStatus.BAD_REQUEST


def test_missing_alert_is_not_found(client: FlaskClient) -> None:
    assert client.get("/api/alerts/9", auth=ANALYST).status_code == HTTPStatus.NOT_FOUND
    assert client.put("/api/alerts/9", json={"status": "closed"}, auth=ANALYST).status_code == HTTPStatus.NOT_FOUND


def test_reopening_a_closed_alert_that_fired_again_is_a_conflict(client: FlaskClient) -> None:
    make_alerts(client)
    closed = client.get("/api/alerts?severity=high", auth=ANALYST).json[0]["id"]
    client.put(f"/api/alerts/{closed}", json={"status": "closed"}, auth=ANALYST)
    ingest(client, dst_port=23)  # the rule fires again and opens a new alert
    response = client.put(f"/api/alerts/{closed}", json={"status": "open"}, auth=ANALYST)
    assert response.status_code == HTTPStatus.CONFLICT
    assert response.json == {"error": "Another alert for the same rule and source is already open"}
