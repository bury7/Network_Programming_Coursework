"""Validation of request values. Errors are ValidationError, which the API turns into a 400 response."""

from typing import Any

MAX_PORT = 65535
MAX_PORTS = 1024


class ValidationError(ValueError):
    pass


def text_field(data: dict[str, Any], name: str, max_length: int = 200) -> str:
    value = data.get(name)
    if not isinstance(value, str) or not value.strip() or len(value) > max_length:
        msg = f"{name} must be a non-empty string of at most {max_length} characters"
        raise ValidationError(msg)
    return value.strip()


def int_field(data: dict[str, Any], name: str, low: int, high: int) -> int:
    value = data.get(name)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        msg = f"{name} must be an integer from {low} to {high}"
        raise ValidationError(msg)
    return value


def parse_ports(spec: str) -> list[int]:
    """Parse "22,80,8000-8010" into a sorted list of unique ports."""
    ports: set[int] = set()
    for part in spec.split(","):
        first, _, last = part.strip().partition("-")
        try:
            start, end = int(first), int(last or first)
        except ValueError:
            msg = f"invalid port or range: {part.strip()!r}"
            raise ValidationError(msg) from None
        if not 1 <= start <= end <= MAX_PORT:
            msg = f"ports must be from 1 to {MAX_PORT}, range start first: {part.strip()!r}"
            raise ValidationError(msg)
        ports.update(range(start, end + 1))
        if len(ports) > MAX_PORTS:
            msg = f"at most {MAX_PORTS} ports per target"
            raise ValidationError(msg)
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
