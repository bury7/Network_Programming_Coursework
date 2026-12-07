"""Mini-SOC: honeypot sensors, port scanning and alerting behind a REST API with Basic Auth."""

from datetime import timedelta
from importlib.metadata import version
from pathlib import Path

from flask import Flask, current_app, g
from werkzeug.exceptions import HTTPException
lazy from flask.typing import ResponseReturnValue

from minisoc import admin, alerts, auth, db, events, stats, targets
from minisoc.notify import TelegramNotifier
from minisoc.scans import ScanRunner

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULTS = {
    "ADMIN_USERNAME": None,
    "ADMIN_PASSWORD": None,
    "SENSOR_NAME": None,
    "SENSOR_KEY": None,
    "TELEGRAM_BOT_TOKEN": None,
    "TELEGRAM_CHAT_ID": None,
    "INTEL_ENABLED": False,
    # Only private and loopback networks by default: scanning hosts you do not own is not allowed.
    "ALLOWED_SCAN_NETWORKS": "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,::1/128",
    "SCAN_TIMEOUT": 0.5,
    "SCAN_SYNC": False,
    "LOGIN_MAX_FAILURES": 5,
    "LOGIN_WINDOW_SECONDS": 900,
    "BRUTEFORCE_HITS": 5,
    "PORTSCAN_PORTS": 3,
    "DETECTION_WINDOW_SECONDS": 300,
    "MAX_CONTENT_LENGTH": 64 * 1024,
}


def handle_http_error(error: HTTPException) -> ResponseReturnValue:
    response = error.get_response()
    response.data = current_app.json.dumps({"error": error.description})
    response.content_type = "application/json"
    return response


def index() -> ResponseReturnValue:
    return {"service": "Mini-SOC", "version": version("network-programming-coursework"), "user": g.user}


def health() -> ResponseReturnValue:
    return {"status": "ok"}


def create_app(config: dict[str, object] | None = None) -> Flask:
    app = Flask(__name__, instance_path=str(PROJECT_ROOT / "instance"))
    app.config.from_mapping(DEFAULTS, DATABASE=str(Path(app.instance_path) / "minisoc.db"))
    # MINISOC_ADMIN_PASSWORD=... sets ADMIN_PASSWORD; numbers and true/false are parsed as JSON.
    app.config.from_prefixed_env("MINISOC")
    if config:
        app.config.update(config)
    app.config["DETECTION_WINDOW"] = timedelta(seconds=app.config["DETECTION_WINDOW_SECONDS"])
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)

    app.extensions["notifier"] = TelegramNotifier(app.config["TELEGRAM_BOT_TOKEN"], app.config["TELEGRAM_CHAT_ID"])
    app.extensions["scan_runner"] = ScanRunner(app)
    db.init_app(app)
    auth.init_app(app)
    app.register_error_handler(HTTPException, handle_http_error)
    app.add_url_rule("/", view_func=index)
    app.add_url_rule("/health", view_func=health)
    for module in (events, alerts, targets, admin, stats):
        app.register_blueprint(module.bp)
    return app
