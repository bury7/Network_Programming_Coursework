"""Mini-SOC: honeypot sensors, port scanning and alerting behind a REST API with Basic Auth."""

from importlib.metadata import version
from pathlib import Path
lazy from collections.abc import Mapping

from flask import Flask, current_app, g
from werkzeug.exceptions import HTTPException
lazy from flask.typing import ResponseReturnValue

from minisoc import admin, alerts, auth, db, events, stats, targets
from minisoc.config import Settings
from minisoc.notify import TelegramNotifier
from minisoc.scans import ScanRunner

PROJECT_ROOT = Path(__file__).resolve().parents[2]
MAX_CONTENT_LENGTH = 64 * 1024


def handle_http_error(error: HTTPException) -> ResponseReturnValue:
    response = error.get_response()
    response.data = current_app.json.dumps({"error": error.description})
    response.content_type = "application/json"
    return response


def index() -> ResponseReturnValue:
    return {"service": "Mini-SOC", "version": version("minisoc"), "user": g.user}


def health() -> ResponseReturnValue:
    return {"status": "ok"}


def create_app(config: Mapping[str, object] | None = None) -> Flask:
    """Build the app; config takes upper-case setting names (DATABASE, ADMIN_PASSWORD, ...) and Flask options."""
    app = Flask(__name__, instance_path=str(PROJECT_ROOT / "instance"))
    config = dict(config or {})
    app.config.update(MAX_CONTENT_LENGTH=MAX_CONTENT_LENGTH, TESTING=bool(config.get("TESTING")))
    app.extensions["settings"] = settings = Settings.load(config, database=str(Path(app.instance_path) / "minisoc.db"))
    Path(settings.database).parent.mkdir(parents=True, exist_ok=True)

    app.extensions["notifier"] = TelegramNotifier(settings.telegram_bot_token, settings.telegram_chat_id)
    app.extensions["scan_runner"] = ScanRunner(app)
    db.init_app(app)
    auth.init_app(app)
    app.register_error_handler(HTTPException, handle_http_error)
    app.add_url_rule("/", view_func=index)
    app.add_url_rule("/health", view_func=health)
    for module in (events, alerts, targets, admin, stats):
        app.register_blueprint(module.bp)
    return app
