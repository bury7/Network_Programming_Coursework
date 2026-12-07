"""HTTP Basic authentication with roles, brute-force lockout and an audit trail."""

from functools import wraps
lazy from collections.abc import Callable

from flask import abort, g, request
from werkzeug.datastructures import WWWAuthenticate

from minisoc.services import services
from minisoc.storage import NewAlert, Role, Severity

# Sensors authenticate with their own key, and the health check is for container probes.
PUBLIC_ENDPOINTS = {"core.health", "events.ingest", "static"}


def remote_addr() -> str:
    return request.remote_addr or "unknown"


def audit(action: str, details: str = "") -> None:
    username = g.user.username if "user" in g else "-"
    services().audit_log.add(username, action, details, remote_addr())


def reject_locked_out() -> None:
    settings = services().settings
    if services().throttle.recent_failures(remote_addr()) >= settings.login_max_failures:
        abort(429, "Too many failed logins, try again later", retry_after=settings.login_window_seconds)


def record_failure(username: str) -> None:
    address, limit = remote_addr(), services().settings.login_max_failures
    services().throttle.record_failure(username, address)
    services().audit_log.add(username or "-", "login.failed", "", address)
    if services().throttle.recent_failures(address) >= limit:
        message = f"API login locked after {limit} failed attempts"
        services().alert_service.raise_alert(NewAlert("api-bruteforce", Severity.HIGH, address, message))


def require_basic_auth() -> None:
    if request.endpoint in PUBLIC_ENDPOINTS:
        return
    reject_locked_out()
    auth = request.authorization
    user = None
    if auth is not None and auth.type == "basic":
        user = services().users.verify(auth.username or "", auth.password or "")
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


def require_admin() -> None:
    if g.user.role != Role.ADMIN:
        abort(403, "This action needs the admin role")


def admin_required[**P, R](view: Callable[P, R]) -> Callable[P, R]:
    @wraps(view)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        require_admin()
        return view(*args, **kwargs)

    return wrapper
