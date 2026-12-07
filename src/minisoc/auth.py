"""HTTP Basic authentication with roles, brute-force lockout and an audit trail."""

from datetime import timedelta
from functools import wraps
lazy from collections.abc import Callable

from flask import Flask, abort, current_app, g, request
from werkzeug.datastructures import WWWAuthenticate

from minisoc.db import get_db
from minisoc.detection import raise_alert
from minisoc.storage import AuditLog, LoginThrottle, UserStore

# Sensors authenticate with their own key, and the health check is for container probes.
PUBLIC_ENDPOINTS = {"health", "events.ingest", "static"}


def remote_addr() -> str:
    return request.remote_addr or "unknown"


def audit(action: str, details: str = "") -> None:
    username = g.user["username"] if "user" in g else "-"
    AuditLog(get_db()).add(username, action, details, remote_addr())


def throttle() -> LoginThrottle:
    return LoginThrottle(get_db(), timedelta(seconds=current_app.config["LOGIN_WINDOW_SECONDS"]))


def reject_locked_out() -> None:
    if throttle().recent_failures(remote_addr()) >= current_app.config["LOGIN_MAX_FAILURES"]:
        abort(
            429,
            "Too many failed logins, try again later",
            retry_after=int(current_app.config["LOGIN_WINDOW_SECONDS"]),
        )


def record_failure(username: str) -> None:
    address = remote_addr()
    throttle().record_failure(username, address)
    AuditLog(get_db()).add(username or "-", "login.failed", "", address)
    if throttle().recent_failures(address) >= current_app.config["LOGIN_MAX_FAILURES"]:
        message = f"API login locked after {current_app.config['LOGIN_MAX_FAILURES']} failed attempts"
        raise_alert(get_db(), current_app.extensions["notifier"], ("api-bruteforce", "high", address, message))


def require_basic_auth() -> None:
    if request.endpoint in PUBLIC_ENDPOINTS:
        return
    reject_locked_out()
    auth = request.authorization
    user = None
    if auth is not None and auth.type == "basic":
        user = UserStore(get_db()).verify(auth.username or "", auth.password or "")
    if user is None:
        if auth is not None:
            record_failure(auth.username or "")
        abort(
            401,
            "Valid username and password are required",
            www_authenticate=WWWAuthenticate("basic", {"realm": "Mini-SOC"}),
        )
    # A successful login does not clear the failures: the lockout ends only when its window expires.
    g.user = user


def admin_required[**P, R](view: Callable[P, R]) -> Callable[P, R]:
    @wraps(view)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        if g.user["role"] != "admin":
            abort(403, "This action needs the admin role")
        return view(*args, **kwargs)

    return wrapper


def init_app(app: Flask) -> None:
    app.before_request(require_basic_auth)
