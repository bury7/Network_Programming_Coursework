"""Helpers shared by the API blueprints: JSON bodies, pagination and field validation."""

import sys
from typing import Any

from flask import abort, request

MAX_LIMIT = 500


def json_object() -> dict[str, Any]:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        abort(400, "Expected a JSON object")
    return data


def text_field(data: dict[str, Any], name: str, max_length: int = 200) -> str:
    value = data.get(name)
    if not isinstance(value, str) or not value.strip() or len(value) > max_length:
        abort(400, f"{name} must be a non-empty string of at most {max_length} characters")
    return value.strip()


def int_field(data: dict[str, Any], name: str, low: int, high: int) -> int:
    value = data.get(name)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        abort(400, f"{name} must be an integer from {low} to {high}")
    return value


def choice_arg(name: str, choices: tuple[str, ...]) -> str | None:
    value = request.args.get(name)
    if value is not None and value not in choices:
        abort(400, f"{name} must be one of: {', '.join(choices)}")
    return value


def int_arg[D: (int, None)](name: str, default: D, low: int, high: int, error: str) -> int | D:
    """Read an integer query argument; a bad value is a 400 instead of being silently ignored."""
    value = request.args.get(name)
    if value is None:
        return default
    try:
        number = int(value)
    except ValueError:
        abort(400, error)
    if not low <= number <= high:
        abort(400, error)
    return number


def pagination() -> tuple[int, int]:
    error = f"limit must be from 1 to {MAX_LIMIT} and offset must not be negative"
    return int_arg("limit", 100, 1, MAX_LIMIT, error), int_arg("offset", 0, 0, sys.maxsize, error)
