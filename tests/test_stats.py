from xml.etree.ElementTree import fromstring

lazy from flask.testing import FlaskClient

from tests.conftest import ANALYST, ingest


def fill(client: FlaskClient) -> None:
    ingest(client, src_ip="198.51.100.9", dst_port=8081, service="http")
    ingest(client)
    ingest(client)


def test_stats_default_to_json(client: FlaskClient) -> None:
    fill(client)
    data = client.get("/api/stats", auth=ANALYST).json
    assert data["events"]["total"] == 3
    assert data["events"]["top_sources"][0] == {"src_ip": "203.0.113.7", "events": 2}
    assert data["events"]["top_ports"][0] == {"dst_port": 2222, "service": "ssh", "events": 2}
    assert data["alerts"] == {"open": 0, "acknowledged": 0, "closed": 0}
    assert (data["sensors"], data["targets"]) == (1, 0)


def test_stats_as_xml(client: FlaskClient) -> None:
    fill(client)
    response = client.get("/api/stats", headers={"Accept": "application/xml"}, auth=ANALYST)
    assert response.mimetype == "application/xml"
    root = fromstring(response.text)
    assert root.findtext("events/total") == "3"
    assert root.findtext("events/top_sources/item/src_ip") == "203.0.113.7"


def test_stats_as_text(client: FlaskClient) -> None:
    fill(client)
    response = client.get("/api/stats", headers={"Accept": "text/plain"}, auth=ANALYST)
    assert response.mimetype == "text/plain"
    assert response.text.startswith("Events: 3\nAlerts: open 0, acknowledged 0, closed 0\n")
    assert "  2222/ssh - 2\n" in response.text
