"""Low-interaction TCP honeypot sensor.

It listens on several ports with fake service banners, records what each client sends and reports every
connection to the Mini-SOC API with its sensor key.
"""

import argparse
import logging
import os
import selectors
import socket
import threading
from dataclasses import dataclass
from typing import Protocol

import requests

BANNERS = {
    "ssh": b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n",
    "telnet": b"\r\nUbuntu 24.04.1 LTS\r\nlogin: ",
    "ftp": b"220 (vsFTPd 3.0.5)\r\n",
    "smtp": b"220 mail.internal ESMTP Postfix (Ubuntu)\r\n",
    "http": b"",
}
HTTP_RESPONSE = (
    b'HTTP/1.1 401 Unauthorized\r\nServer: nginx/1.24.0\r\nWWW-Authenticate: Basic realm="admin"\r\n'
    b"Content-Length: 0\r\nConnection: close\r\n\r\n"
)
DEFAULT_LISTEN = "2222:ssh,2323:telnet,2121:ftp,2525:smtp,8081:http"
MAX_PORT = 65535

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Listener:
    port: int
    service: str


def parse_listeners(spec: str) -> list[Listener]:
    """Parse "2222:ssh,8081:http" into listeners."""
    listeners = []
    for part in filter(None, (item.strip() for item in spec.split(","))):
        port, _, service = part.partition(":")
        if not port.isdigit() or not 1 <= int(port) <= MAX_PORT or service not in BANNERS:
            msg = f"invalid listener {part!r}, expected PORT:SERVICE with service one of {', '.join(BANNERS)}"
            raise ValueError(msg)
        listeners.append(Listener(int(port), service))
    return listeners


class EventReporter(Protocol):
    def report(self, event: dict[str, str | int]) -> bool: ...


class Reporter:
    """Posts events to the Mini-SOC API with the sensor key."""

    def __init__(self, api_url: str, key: str, timeout: float = 5, session: requests.Session | None = None) -> None:
        self.url = f"{api_url.rstrip('/')}/api/events"
        self.session = session or requests.Session()
        self.session.headers["X-Sensor-Key"] = key
        self.timeout = timeout

    def report(self, event: dict[str, str | int]) -> bool:
        try:
            response = self.session.post(self.url, json=event, timeout=self.timeout)
            response.raise_for_status()
        except requests.RequestException as error:
            logger.warning("Could not report event from %s: %s", event["src_ip"], error)
            return False
        return True


class Honeypot:
    def __init__(  # noqa: PLR0913
        self,
        listeners: list[Listener],
        reporter: EventReporter,
        *,
        host: str = "0.0.0.0",  # noqa: S104 - a sensor has to be reachable by attackers
        read_timeout: float = 5,
        max_payload: int = 1024,
        max_clients: int = 64,
    ) -> None:
        self.listeners = listeners
        self.reporter = reporter
        self.host = host
        self.read_timeout = read_timeout
        self.max_payload = max_payload
        self.slots = threading.BoundedSemaphore(max_clients)
        self.selector = selectors.DefaultSelector()
        self.stopped = threading.Event()
        self.ready = threading.Event()

    def serve_forever(self) -> None:
        sockets: list[socket.socket] = []
        try:
            for listener in self.listeners:
                server = socket.create_server((self.host, listener.port), reuse_port=False)
                sockets.append(server)
                server.setblocking(False)  # noqa: FBT003
                self.selector.register(server, selectors.EVENT_READ, listener)
            self.ready.set()
            while not self.stopped.is_set():
                for key, _ in self.selector.select(timeout=0.2):
                    self.accept(key.fileobj, key.data)  # ty: ignore[invalid-argument-type]
        finally:
            # Also runs when a later port fails to bind, so the sockets bound before it are not leaked.
            for server in sockets:
                server.close()
            self.selector.close()

    def accept(self, server: socket.socket, listener: Listener) -> None:
        try:
            connection, address = server.accept()
        except BlockingIOError:
            return
        if not self.slots.acquire(blocking=False):
            # Too many clients at once: drop the connection instead of letting a flood exhaust threads.
            connection.close()
            return
        threading.Thread(target=self.handle, args=(connection, address, listener), daemon=True).start()

    def handle(self, connection: socket.socket, address: tuple[str, int], listener: Listener) -> None:
        try:
            with connection:
                connection.setblocking(True)  # noqa: FBT003
                connection.settimeout(self.read_timeout)
                payload = self.interact(connection, listener.service)
            self.reporter.report(
                {
                    "src_ip": address[0],
                    "src_port": address[1],
                    "dst_port": listener.port,
                    "service": listener.service,
                    "payload": payload.decode("utf-8", errors="replace"),
                }
            )
        finally:
            self.slots.release()

    def interact(self, connection: socket.socket, service: str) -> bytes:
        received = b""
        try:
            connection.sendall(BANNERS[service])
            while len(received) < self.max_payload:
                chunk = connection.recv(self.max_payload - len(received))
                if not chunk:
                    break
                received += chunk
                if service == "http" and b"\r\n\r\n" in received:
                    connection.sendall(HTTP_RESPONSE)
                    break
        except OSError:
            pass  # Timeouts and resets are normal for scanners; whatever arrived is still reported.
        return received

    def stop(self) -> None:
        self.stopped.set()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Mini-SOC TCP honeypot sensor")
    parser.add_argument("--api-url", default=os.getenv("SENSOR_API_URL", "http://127.0.0.1:5000"))
    parser.add_argument("--key", default=os.getenv("SENSOR_KEY"), help="sensor key (or SENSOR_KEY)")
    parser.add_argument("--host", default=os.getenv("HONEYPOT_HOST", "0.0.0.0"))  # noqa: S104
    parser.add_argument(
        "--listen",
        type=parse_listeners,
        # argparse runs a string default through type too, so a bad HONEYPOT_LISTEN is a usage error, not a crash.
        default=os.getenv("HONEYPOT_LISTEN", DEFAULT_LISTEN),
        help=f"PORT:SERVICE list, default {DEFAULT_LISTEN}",
    )
    args = parser.parse_args(argv)
    if not args.key:
        parser.error("a sensor key is required: pass --key or set SENSOR_KEY")
    return args


def main(argv: list[str] | None = None) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    args = parse_args(argv)
    honeypot = Honeypot(args.listen, Reporter(args.api_url, args.key), host=args.host)
    logger.info("Honeypot listening on %s", ", ".join(f"{item.port}/{item.service}" for item in args.listen))
    try:
        honeypot.serve_forever()
    except KeyboardInterrupt:
        logger.info("Honeypot stopped")


if __name__ == "__main__":
    main()
