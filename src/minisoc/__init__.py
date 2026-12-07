"""Mini-SOC: honeypot sensors, port scanning and alerting behind a REST API with Basic Auth."""

import logging
from contextlib import closing
from pathlib import Path
lazy from collections.abc import Mapping

from flask import Flask
from werkzeug.exceptions import HTTPException

from minisoc import admin, alerts, auth, core, events, scans, stats, targets
from minisoc.cli import COMMANDS
from minisoc.config import Settings
from minisoc.detection import default_rules
from minisoc.intel import IpIntel
from minisoc.notify import build_notifier
from minisoc.runner import Scanner, ScanRunner
from minisoc.scanner import PortScanner, parse_networks
from minisoc.services import Components, close_connection
from minisoc.storage import SensorStore, UserStore, connect, init_db
from minisoc.validation import ValidationError
from minisoc.web import handle_http_error, handle_validation_error
lazy from minisoc.notify import Notifier

PROJECT_ROOT = Path(__file__).resolve().parents[2]
MAX_CONTENT_LENGTH = 64 * 1024

logger = logging.getLogger(__name__)


def build_components(
    settings: Settings,
    *,
    notifier: Notifier | None = None,
    scanner: Scanner | None = None,
    intel: IpIntel | None = None,
) -> Components:
    notifier = notifier or build_notifier(settings.telegram_bot_token, settings.telegram_chat_id)
    scanner = scanner or PortScanner(parse_networks(settings.allowed_scan_networks), settings.scan_timeout)
    runner = ScanRunner(
        settings.database,
        scanner,
        notifier,
        synchronous=settings.scan_sync,
        workers=settings.scan_workers,
        queue_size=settings.scan_queue_size,
    )
    return Components(settings, notifier, scanner, runner, intel or IpIntel(), default_rules(settings))


def bootstrap(components: Components) -> None:
    """Create the schema, close scans a previous run left open and add the admin and sensor from the settings."""
    settings = components.settings
    init_db(settings.database)
    if failed := components.scan_runner.fail_unfinished():
        logger.warning("Marked %s unfinished scans from a previous run as failed", failed)
    with closing(connect(settings.database)) as connection:
        if settings.admin_username and settings.admin_password:
            UserStore(connection).save(settings.admin_username, settings.admin_password, "admin")
        if settings.sensor_name and settings.sensor_key:
            SensorStore(connection).save(settings.sensor_name, settings.sensor_key)


def create_app(
    config: Mapping[str, object] | None = None,
    *,
    notifier: Notifier | None = None,
    scanner: Scanner | None = None,
    intel: IpIntel | None = None,
) -> Flask:
    """Build the app.

    config takes upper-case setting names (DATABASE, ADMIN_PASSWORD, ...) that win over MINISOC_* variables;
    notifier, scanner and intel replace the real ones, which tests use to avoid the network.
    """
    app = Flask(__name__, instance_path=str(PROJECT_ROOT / "instance"))
    config = dict(config or {})
    app.config.update(MAX_CONTENT_LENGTH=MAX_CONTENT_LENGTH, TESTING=bool(config.get("TESTING")))
    settings = Settings.load(config, database=str(Path(app.instance_path) / "minisoc.db"))
    Path(settings.database).parent.mkdir(parents=True, exist_ok=True)

    components = build_components(settings, notifier=notifier, scanner=scanner, intel=intel)
    bootstrap(components)
    app.extensions["minisoc"] = components

    app.before_request(auth.require_basic_auth)
    app.teardown_appcontext(close_connection)
    app.register_error_handler(HTTPException, handle_http_error)
    app.register_error_handler(ValidationError, handle_validation_error)
    for command in COMMANDS:
        app.cli.add_command(command)
    for module in (core, events, alerts, targets, scans, admin, stats):
        app.register_blueprint(module.bp)
    return app
