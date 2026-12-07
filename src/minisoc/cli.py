"""Flask CLI commands for users and sensors."""

import click
from flask.cli import with_appcontext

from minisoc.services import services
from minisoc.storage import Role


@click.command("add-user")
@click.argument("username")
@click.option(
    "--role", type=click.Choice([role.value for role in Role]), default=Role.ANALYST.value, show_default=True
)
@click.password_option()
@with_appcontext
def add_user_command(username: str, role: str, password: str) -> None:
    """Create a user or change the password and role of an existing one."""
    services().users.save(username, password, role)
    click.echo(f"User {username} saved with role {role}.")


@click.command("add-sensor")
@click.argument("name")
@with_appcontext
def add_sensor_command(name: str) -> None:
    """Create a honeypot sensor or rotate its key, and print the key once."""
    key = services().sensors.save(name)
    click.echo(f"Sensor {name} key: {key}")


COMMANDS = (add_user_command, add_sensor_command)
