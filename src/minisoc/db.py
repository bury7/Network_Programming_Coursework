lazy import sqlite3

import click
from flask import Flask, current_app, g
from flask.cli import with_appcontext

from minisoc.storage import ROLES, SensorStore, UserStore, connect


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE"])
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
    config = app.config
    with app.app_context():
        # WAL lets readers work while a scan or a sensor writes; the mode is stored in the database file.
        get_db().execute("PRAGMA journal_mode = WAL")
        if config["ADMIN_USERNAME"] and config["ADMIN_PASSWORD"]:
            UserStore(get_db()).save(config["ADMIN_USERNAME"], config["ADMIN_PASSWORD"], "admin")
        if config["SENSOR_NAME"] and config["SENSOR_KEY"]:
            SensorStore(get_db()).save(config["SENSOR_NAME"], config["SENSOR_KEY"])


def init_app(app: Flask) -> None:
    app.teardown_appcontext(close_db)
    app.cli.add_command(add_user_command)
    app.cli.add_command(add_sensor_command)
    bootstrap(app)
