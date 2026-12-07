import socket
import threading
import time
lazy from collections.abc import Iterator

import pytest
import requests

from minisoc import honeypot
from minisoc.honeypot import Honeypot, Listener, Reporter
from tests.conftest import free_port


class RecordingReporter:
    def __init__(self) -> None:
        self.events: list[dict[str, str | int]] = []
        self.received = threading.Event()

    def report(self, event: dict[str, str | int]) -> bool:
        self.events.append(event)
        self.received.set()
        return True


@pytest.fixture
def running() -> Iterator[tuple[Honeypot, RecordingReporter, dict[str, int]]]:
    ports = {"ssh": free_port(), "http": free_port()}
    reporter = RecordingReporter()
    pot = Honeypot(
        [Listener(port, service) for service, port in ports.items()],
        reporter,
        host="127.0.0.1",
        read_timeout=0.3,
        max_payload=64,
    )
    thread = threading.Thread(target=pot.serve_forever, daemon=True)
    thread.start()
    assert pot.ready.wait(5)
    yield pot, reporter, ports
    pot.stop()
    thread.join(5)


def test_parse_listeners() -> None:
    assert honeypot.parse_listeners("2222:ssh, 8081:http,") == [Listener(2222, "ssh"), Listener(8081, "http")]
    for bad in ("22", "abc:ssh", "70000:ssh", "23:gopher"):
        with pytest.raises(ValueError, match="invalid listener"):
            honeypot.parse_listeners(bad)


def test_ssh_listener_sends_banner_and_reports_the_payload(running: tuple[Honeypot, RecordingReporter, dict]) -> None:
    _, reporter, ports = running
    with socket.create_connection(("127.0.0.1", ports["ssh"]), timeout=2) as client:
        assert client.recv(100).startswith(b"SSH-2.0-OpenSSH")
        client.sendall(b"SSH-2.0-libssh\r\n")
    assert reporter.received.wait(5)
    event = reporter.events[0]
    assert event["dst_port"] == ports["ssh"]
    assert event["service"] == "ssh"
    assert event["src_ip"] == "127.0.0.1"
    assert event["payload"] == "SSH-2.0-libssh\r\n"


def test_http_listener_answers_and_caps_the_payload(running: tuple[Honeypot, RecordingReporter, dict]) -> None:
    _, reporter, ports = running
    with socket.create_connection(("127.0.0.1", ports["http"]), timeout=2) as client:
        client.sendall(b"GET /admin HTTP/1.1\r\nHost: x\r\n\r\n")
        assert client.recv(200).startswith(b"HTTP/1.1 401 Unauthorized")
    assert reporter.received.wait(5)
    assert str(reporter.events[0]["payload"]).startswith("GET /admin")

    reporter.received.clear()
    with socket.create_connection(("127.0.0.1", ports["http"]), timeout=2) as client:
        client.sendall(b"A" * 200)
    assert reporter.received.wait(5)
    assert len(str(reporter.events[1]["payload"])) == 64


def test_silent_client_is_reported_after_the_timeout(running: tuple[Honeypot, RecordingReporter, dict]) -> None:
    _, reporter, ports = running
    with socket.create_connection(("127.0.0.1", ports["ssh"]), timeout=2) as client:
        client.recv(100)
        assert reporter.received.wait(5)
    assert reporter.events[0]["payload"] == ""


def test_connections_over_the_limit_are_dropped(running: tuple[Honeypot, RecordingReporter, dict]) -> None:
    pot, reporter, ports = running
    for _ in range(64):
        pot.slots.acquire()
    with socket.create_connection(("127.0.0.1", ports["ssh"]), timeout=2) as client:
        assert client.recv(100) == b""
    time.sleep(0.3)
    assert reporter.events == []


def test_accept_ignores_a_connection_that_is_already_gone() -> None:
    server = socket.create_server(("127.0.0.1", 0))
    server.setblocking(False)  # noqa: FBT003
    with server:
        Honeypot([], RecordingReporter()).accept(server, Listener(1, "ssh"))


class FakeSession:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.headers: dict[str, str] = {}
        self.calls: list[tuple[str, dict[str, object]]] = []

    def post(self, url: str, **kwargs: object) -> FakeSession:
        if self.fail:
            raise requests.ConnectionError
        self.calls.append((url, kwargs))
        return self

    def raise_for_status(self) -> None:
        pass


def test_reporter_posts_events_with_the_sensor_key() -> None:
    session = FakeSession()
    reporter = Reporter("http://soc:5000/", "key-1", session=session)
    assert reporter.report({"src_ip": "192.0.2.1"}) is True
    assert session.calls == [("http://soc:5000/api/events", {"json": {"src_ip": "192.0.2.1"}, "timeout": 5})]
    assert session.headers["X-Sensor-Key"] == "key-1"


def test_reporter_survives_api_errors() -> None:
    reporter = Reporter("http://soc:5000", "key-1", session=FakeSession(fail=True))
    assert reporter.report({"src_ip": "192.0.2.1"}) is False


def test_a_port_that_cannot_be_bound_releases_the_ports_bound_before_it() -> None:
    first = free_port()
    with socket.create_server(("127.0.0.1", 0)) as taken:
        pot = Honeypot(
            [Listener(first, "ssh"), Listener(taken.getsockname()[1], "http")], RecordingReporter(), host="127.0.0.1"
        )
        with pytest.raises(OSError, match="in use"):
            pot.serve_forever()
    with socket.create_server(("127.0.0.1", first)):  # free again
        pass


def test_parse_args_reads_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENSOR_KEY", "env-key")
    args = honeypot.parse_args(["--listen", "2200:ssh"])
    assert (args.key, args.listen, args.api_url) == ("env-key", [Listener(2200, "ssh")], "http://127.0.0.1:5000")


def test_parse_args_reports_a_bad_listen_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HONEYPOT_LISTEN", "22:gopher")
    with pytest.raises(SystemExit):
        honeypot.parse_args(["--key", "k"])


def test_parse_args_requires_a_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SENSOR_KEY", raising=False)
    with pytest.raises(SystemExit):
        honeypot.parse_args([])


def test_main_stops_on_ctrl_c(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    def interrupt(_self: Honeypot) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(Honeypot, "serve_forever", interrupt)
    caplog.set_level("INFO")
    honeypot.main(["--key", "k", "--listen", "2200:ssh"])
    assert "Honeypot stopped" in caplog.text
