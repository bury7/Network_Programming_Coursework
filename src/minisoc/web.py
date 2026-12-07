"""Helpers shared by the API blueprints: JSON bodies, query arguments and JSON error responses."""

import sys
from typing import Any
lazy from enum import StrEnum

from flask import abort, current_app, request
lazy from flask.typing import ResponseReturnValue
lazy from werkzeug.exceptions import HTTPException

lazy from minisoc.validation import ValidationError

MAX_LIMIT = 500


def json_object() -> dict[str, Any]:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        abort(400, "Expected a JSON object")
    return data


def choice_arg(name: str, choices: type[StrEnum]) -> str | None:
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


def handle_http_error(error: HTTPException) -> ResponseReturnValue:
    response = error.get_response()  # keeps headers such as WWW-Authenticate and Retry-After
    response.data = current_app.json.dumps({"error": error.description})
    response.content_type = "application/json"
    return response


def handle_validation_error(error: ValidationError) -> ResponseReturnValue:
    return {"error": str(error)}, 400
