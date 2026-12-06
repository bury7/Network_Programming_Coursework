"""Helpers shared by the API blueprints: JSON bodies, pagination and field validation."""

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


def pagination() -> tuple[int, int]:
    limit = request.args.get("limit", 100, type=int)
    offset = request.args.get("offset", 0, type=int)
    if not 1 <= limit <= MAX_LIMIT or offset < 0:
        abort(400, f"limit must be from 1 to {MAX_LIMIT} and offset must not be negative")
    return limit, offset
