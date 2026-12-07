"""Typed application settings from MINISOC_* environment variables and an optional override mapping."""

import os
from dataclasses import dataclass, fields
from datetime import timedelta
lazy from collections.abc import Mapping

from flask import current_app

ENV_PREFIX = "MINISOC_"
TRUE_WORDS = {"1", "true", "yes", "on"}
FALSE_WORDS = {"0", "false", "no", "off", ""}


@dataclass(frozen=True, kw_only=True)
class Settings:
    database: str
    admin_username: str | None = None
    admin_password: str | None = None
    sensor_name: str | None = None
    sensor_key: str | None = None
    telegram_bot_token: str | None = None
    telegram_chat_id: str | None = None
    intel_enabled: bool = False
    # Only private and loopback networks by default: scanning hosts you do not own is not allowed.
    allowed_scan_networks: str = "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,::1/128"
    scan_timeout: float = 0.5
    scan_sync: bool = False
    scan_workers: int = 2
    scan_queue_size: int = 20
    login_max_failures: int = 5
    login_window_seconds: int = 900
    bruteforce_hits: int = 5
    portscan_ports: int = 3
    detection_window_seconds: int = 300

    @property
    def login_window(self) -> timedelta:
        return timedelta(seconds=self.login_window_seconds)

    @property
    def detection_window(self) -> timedelta:
        return timedelta(seconds=self.detection_window_seconds)

    @classmethod
    def load(
        cls,
        overrides: Mapping[str, object] | None = None,
        environ: Mapping[str, str] = os.environ,
        *,
        database: str,
    ) -> Settings:
        """Build the settings: overrides (upper-case names) win over MINISOC_* variables, which win over defaults.

        Environment values stay plain strings until converted here, so a password such as "123" or "true" is
        never turned into a number or a boolean.
        """
        overrides = overrides or {}
        values: dict[str, object] = {"database": database}
        for field in fields(cls):
            name = field.name.upper()
            if name in overrides:
                values[field.name] = overrides[name]
            elif ENV_PREFIX + name in environ:
                values[field.name] = convert(name, environ[ENV_PREFIX + name], field.default)
        return cls(**values)  # ty: ignore[invalid-argument-type]


def settings() -> Settings:
    """The settings of the running app."""
    return current_app.extensions["settings"]


def parse_bool(text: str) -> bool:
    word = text.strip().lower()
    if word not in TRUE_WORDS | FALSE_WORDS:
        raise ValueError(text)
    return word in TRUE_WORDS


def convert(name: str, text: str, default: object) -> object:
    """Convert an environment string to the type of the setting's default value."""
    parsers = {bool: parse_bool, int: int, float: float}
    parser = parsers.get(type(default), lambda value: value or None)
    try:
        return parser(text)
    except ValueError:
        msg = f"{ENV_PREFIX}{name} has an invalid value {text!r} for {type(default).__name__}"
        raise ValueError(msg) from None
