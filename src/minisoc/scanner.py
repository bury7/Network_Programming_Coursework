"""TCP connect scanner with banner grabbing, limited to networks the operator allows."""

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor

MAX_PORTS = 1024
MAX_PORT = 65535
BANNER_SIZE = 256

type IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
type IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class ScanNotAllowedError(ValueError):
    pass


def parse_ports(spec: str) -> list[int]:
    """Parse "22,80,8000-8010" into a sorted list of unique ports."""
    ports: set[int] = set()
    for part in spec.split(","):
        first, _, last = part.strip().partition("-")
        try:
            start, end = int(first), int(last or first)
        except ValueError:
            msg = f"invalid port or range: {part.strip()!r}"
            raise ValueError(msg) from None
        if not 1 <= start <= end <= MAX_PORT:
            msg = f"ports must be from 1 to {MAX_PORT}, range start first: {part.strip()!r}"
            raise ValueError(msg)
        ports.update(range(start, end + 1))
        if len(ports) > MAX_PORTS:
            msg = f"at most {MAX_PORTS} ports per target"
            raise ValueError(msg)
    return sorted(ports)


def format_ports(ports: list[int]) -> str:
    """Join sorted ports back into the compact form: [22, 80, 81, 82] -> "22,80-82"."""
    ranges: list[list[int]] = []
    for port in ports:
        if ranges and port == ranges[-1][1] + 1:
            ranges[-1][1] = port
        else:
            ranges.append([port, port])
    return ",".join(str(start) if start == end else f"{start}-{end}" for start, end in ranges)


def parse_networks(spec: str) -> list[IPNetwork]:
    return [ipaddress.ip_network(part.strip()) for part in spec.split(",") if part.strip()]


def resolve(host: str) -> list[IPAddress]:
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        msg = f"cannot resolve host {host!r}"
        raise ScanNotAllowedError(msg) from None
    return sorted({ipaddress.ip_address(info[4][0]) for info in infos}, key=str)


def allowed_address(host: str, networks: list[IPNetwork]) -> str:
    """Resolve the host and return its address, or refuse when any address is outside the allowed networks."""
    addresses = resolve(host)
    outside = [str(address) for address in addresses if not any(address in network for network in networks)]
    if outside:
        msg = f"{host} resolves to {', '.join(outside)}, outside the allowed networks"
        raise ScanNotAllowedError(msg)
    return str(addresses[0])


def clean_banner(data: bytes) -> str:
    text = data.decode("utf-8", errors="replace")
    return "".join(char if char.isprintable() else " " for char in text).strip()


def probe(address: str, port: int, timeout: float) -> str | None:
    """Return the service banner ("" if it sends none) for an open port, or None if the port is closed."""
    try:
        with socket.create_connection((address, port), timeout=timeout) as connection:
            try:
                return clean_banner(connection.recv(BANNER_SIZE))
            except TimeoutError:
                return ""
    except OSError:
        return None


def scan(address: str, ports: list[int], timeout: float, workers: int = 64) -> dict[int, str]:
    with ThreadPoolExecutor(max_workers=min(workers, len(ports) or 1)) as executor:
        banners = executor.map(lambda port: probe(address, port, timeout), ports)
        return {port: banner for port, banner in zip(ports, banners, strict=True) if banner is not None}
