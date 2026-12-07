"""Service info for authenticated users and the health check for container probes."""

from importlib.metadata import version

from flask import Blueprint, g
lazy from flask.typing import ResponseReturnValue

bp = Blueprint("core", __name__)


@bp.get("/")
def index() -> ResponseReturnValue:
    return {"service": "Mini-SOC", "version": version("minisoc"), "user": g.user}


@bp.get("/health")
def health() -> ResponseReturnValue:
    return {"status": "ok"}
