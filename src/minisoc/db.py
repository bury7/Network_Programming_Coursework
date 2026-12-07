lazy import sqlite3

import click
from flask import Flask, g
from flask.cli import with_appcontext

from minisoc.config import settings
from minisoc.storage import ROLES, SensorStore, UserStore, connect


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = connect(settings().database)
    return g.db


def close_db(_error: BaseException | None = None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


@click.command("add-user")
@click.argument("username")
@click.option("--role", type=click.Choice(ROLES), default="analyst", show_default=True)
@click.password_option()
@with_appcontext
def add_user_command(username: str, role: str, password: str) -> None:
    """Create a user or change the password and role of an existing one."""
    UserStore(get_db()).save(username, password, role)
    click.echo(f"User {username} saved with role {role}.")


@click.command("add-sensor")
@click.argument("name")
@with_appcontext
def add_sensor_command(name: str) -> None:
    """Create a honeypot sensor or rotate its key, and print the key once."""
    try:
        key = SensorStore(get_db()).save(name)
    except ValueError as error:
        raise click.ClickException(str(error)) from None
    click.echo(f"Sensor {name} key: {key}")


def bootstrap(app: Flask) -> None:
    """Create the admin and the sensor given in the config, so a fresh container is usable at once."""
    with app.app_context():
        config = settings()
        # WAL lets readers work while a scan or a sensor writes; the mode is stored in the database file.
        get_db().execute("PRAGMA journal_mode = WAL")
        if config.admin_username and config.admin_password:
            UserStore(get_db()).save(config.admin_username, config.admin_password, "admin")
        if config.sensor_name and config.sensor_key:
            SensorStore(get_db()).save(config.sensor_name, config.sensor_key)


def init_app(app: Flask) -> None:
    app.teardown_appcontext(close_db)
    app.cli.add_command(add_user_command)
    app.cli.add_command(add_sensor_command)
    bootstrap(app)
