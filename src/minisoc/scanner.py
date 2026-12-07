"""TCP connect scanner with banner grabbing, limited to networks the operator allows."""

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

BANNER_SIZE = 256

type IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
type IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class ScanNotAllowedError(ValueError):
    pass


def parse_networks(spec: str) -> tuple[IPNetwork, ...]:
    return tuple(ipaddress.ip_network(part.strip()) for part in spec.split(",") if part.strip())


def resolve(host: str) -> list[IPAddress]:
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        msg = f"cannot resolve host {host!r}"
        raise ScanNotAllowedError(msg) from None
    return sorted({ipaddress.ip_address(info[4][0]) for info in infos}, key=str)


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


@dataclass(frozen=True)
class PortScanner:
    """TCP connect scanner that refuses hosts outside the allowed networks."""

    networks: tuple[IPNetwork, ...]
    timeout: float = 0.5
    workers: int = 64

    def allowed_address(self, host: str) -> str:
        """Resolve the host and return its address, or refuse when any address is outside the allowed networks."""
        addresses = resolve(host)
        outside = [str(address) for address in addresses if not any(address in net for net in self.networks)]
        if outside:
            msg = f"{host} resolves to {', '.join(outside)}, outside the allowed networks"
            raise ScanNotAllowedError(msg)
        return str(addresses[0])

    def scan(self, address: str, ports: list[int]) -> dict[int, str]:
        """Return the banner of every open port."""
        with ThreadPoolExecutor(max_workers=min(self.workers, len(ports) or 1)) as executor:
            banners = executor.map(lambda port: probe(address, port, self.timeout), ports)
            return {port: banner for port, banner in zip(ports, banners, strict=True) if banner is not None}
