"""Row types returned by the stores and the values they accept. Flask serialises the dataclasses to JSON as is."""

import ipaddress
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from minisoc.validation import MAX_PORT, ValidationError, format_ports, int_field, parse_ports, text_field

MAX_PAYLOAD = 2048


class Role(StrEnum):
    ADMIN = "admin"
    ANALYST = "analyst"


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class AlertStatus(StrEnum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    CLOSED = "closed"


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"


@dataclass(frozen=True)
class Identity:
    """The user a request is authenticated as."""

    username: str
    role: str


@dataclass(frozen=True)
class User:
    username: str
    role: str
    created_at: str


@dataclass(frozen=True)
class Sensor:
    name: str
    created_at: str
    last_seen: str | None


@dataclass(frozen=True)
class NewEvent:
    src_ip: str
    src_port: int
    dst_port: int
    service: str
    payload: str

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> NewEvent:
        src_ip = text_field(data, "src_ip", 45)
        try:
            src_ip = str(ipaddress.ip_address(src_ip))
        except ValueError:
            msg = "src_ip must be an IP address"
            raise ValidationError(msg) from None
        payload = data.get("payload", "")
        if not isinstance(payload, str):
            msg = "payload must be a string"
            raise ValidationError(msg)
        return cls(
            src_ip=src_ip,
            src_port=int_field(data, "src_port", 0, MAX_PORT),
            dst_port=int_field(data, "dst_port", 1, MAX_PORT),
            service=text_field(data, "service", 32),
            payload=payload[:MAX_PAYLOAD],
        )


@dataclass(frozen=True)
class Event:
    id: int
    sensor: str
    src_ip: str
    src_port: int
    dst_port: int
    service: str
    payload: str
    created_at: str


@dataclass(frozen=True)
class NewAlert:
    rule: str
    severity: Severity
    source: str
    message: str


@dataclass(frozen=True)
class Alert:
    id: int
    rule: str
    severity: str
    source: str
    message: str
    status: str
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class NewTarget:
    name: str
    host: str
    ports: str

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> NewTarget:
        """Check the shape of a target; whether its host may be scanned is up to the scanner."""
        host = text_field(data, "host", 253)
        ports = text_field(data, "ports", 500)
        try:
            ports = format_ports(parse_ports(ports))
        except ValidationError as error:
            msg = f"ports: {error}"
            raise ValidationError(msg) from None
        return cls(name=text_field(data, "name"), host=host, ports=ports)


@dataclass(frozen=True)
class Target:
    id: int
    name: str
    host: str
    ports: str
    created_by: str
    created_at: str


@dataclass(frozen=True)
class Scan:
    id: int
    target_id: int
    status: str
    requested_by: str
    created_at: str
    finished_at: str | None
    error: str | None


@dataclass(frozen=True)
class OpenPort:
    port: int
    banner: str


@dataclass(frozen=True)
class AuditEntry:
    id: int
    username: str
    action: str
    details: str
    remote_addr: str
    created_at: str


@dataclass(frozen=True)
class IpInfo:
    ip: str
    country: str
    asn: str
    isp: str
