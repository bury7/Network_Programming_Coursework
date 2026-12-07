import ipaddress
import threading
lazy import socket

import pytest

from minisoc import scanner, validation
from minisoc.scanner import PortScanner
from tests.conftest import free_port

LOCAL = PortScanner(scanner.parse_networks("127.0.0.0/8"))


@pytest.mark.parametrize(
    ("spec", "ports"),
    [("22", [22]), ("80, 22,22", [22, 80]), ("8000-8003,1", [1, 8000, 8001, 8002, 8003])],
)
def test_parse_ports_accepts_lists_and_ranges(spec: str, ports: list[int]) -> None:
    assert validation.parse_ports(spec) == ports


@pytest.mark.parametrize(
    ("spec", "error"),
    [
        ("ssh", "invalid port or range"),
        ("0", "ports must be from 1 to 65535"),
        ("90-80", "ports must be from 1 to 65535"),
        ("70000", "ports must be from 1 to 65535"),
        ("1-2000", "at most 1024 ports"),
    ],
)
def test_parse_ports_rejects_bad_specs(spec: str, error: str) -> None:
    with pytest.raises(ValueError, match=error):
        validation.parse_ports(spec)


@pytest.mark.parametrize(
    ("ports", "spec"), [([], ""), ([22], "22"), ([22, 80, 81, 82, 443], "22,80-82,443"), ([1, 2], "1-2")]
)
def test_format_ports_joins_ranges(ports: list[int], spec: str) -> None:
    assert validation.format_ports(ports) == spec


def test_parse_networks_skips_empty_parts() -> None:
    assert scanner.parse_networks("10.0.0.0/8, ,::1/128") == (
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("::1/128"),
    )


def test_allowed_address_resolves_names_inside_allowed_networks() -> None:
    both = PortScanner(scanner.parse_networks("127.0.0.0/8,::1/128"))
    assert both.allowed_address("localhost") in {"127.0.0.1", "::1"}
    assert LOCAL.allowed_address("127.0.0.5") == "127.0.0.5"


def test_allowed_address_refuses_outside_and_unresolvable_hosts() -> None:
    with pytest.raises(scanner.ScanNotAllowedError, match="outside the allowed networks"):
        LOCAL.allowed_address("192.0.2.10")
    with pytest.raises(scanner.ScanNotAllowedError, match="cannot resolve"):
        LOCAL.allowed_address("no-such-host.invalid")


def test_clean_banner_replaces_control_characters() -> None:
    assert scanner.clean_banner(b"SSH-2.0\x00test\r\n\xff") == "SSH-2.0 test  �".strip()


def serve_once(server: socket.socket, banner: bytes) -> threading.Thread:
    def run() -> None:
        connection, _ = server.accept()
        with connection:
            if banner:
                connection.sendall(banner)
            connection.recv(1)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


def test_probe_reads_the_banner_of_an_open_port(listener: socket.socket) -> None:
    serve_once(listener, b"220 ftp ready\r\n")
    assert scanner.probe("127.0.0.1", listener.getsockname()[1], 1) == "220 ftp ready"


def test_probe_returns_empty_banner_for_a_silent_service(listener: socket.socket) -> None:
    serve_once(listener, b"")
    assert scanner.probe("127.0.0.1", listener.getsockname()[1], 0.2) == ""


def test_probe_returns_none_for_a_closed_port() -> None:
    assert scanner.probe("127.0.0.1", free_port(), 0.2) is None


def test_scan_reports_only_open_ports(listener: socket.socket) -> None:
    port = listener.getsockname()[1]
    serve_once(listener, b"hello")
    closed = free_port()
    local = PortScanner(LOCAL.networks, timeout=1)
    assert local.scan("127.0.0.1", [port, closed]) == {port: "hello"}
    assert local.scan("127.0.0.1", []) == {}
