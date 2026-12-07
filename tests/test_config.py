from datetime import timedelta

import pytest

from minisoc.config import Settings


def test_environment_values_are_converted_to_the_setting_types() -> None:
    settings = Settings.load(
        environ={
            "MINISOC_INTEL_ENABLED": "yes",
            "MINISOC_LOGIN_MAX_FAILURES": "7",
            "MINISOC_SCAN_TIMEOUT": "1.5",
            "MINISOC_DETECTION_WINDOW_SECONDS": "60",
            "MINISOC_TELEGRAM_BOT_TOKEN": "",
        },
        database="db.sqlite",
    )
    assert settings.intel_enabled is True
    assert settings.login_max_failures == 7
    assert settings.scan_timeout == 1.5
    assert settings.detection_window == timedelta(minutes=1)
    assert settings.telegram_bot_token is None


def test_secrets_stay_plain_strings() -> None:
    environ = {"MINISOC_ADMIN_PASSWORD": "123456", "MINISOC_SENSOR_KEY": "true", "MINISOC_ADMIN_USERNAME": "null"}
    settings = Settings.load(environ=environ, database="db.sqlite")
    assert (settings.admin_password, settings.sensor_key, settings.admin_username) == ("123456", "true", "null")


def test_overrides_win_over_the_environment_and_defaults_fill_the_rest() -> None:
    settings = Settings.load(
        {"LOGIN_MAX_FAILURES": 3, "DATABASE": "other.sqlite"},
        {"MINISOC_LOGIN_MAX_FAILURES": "9"},
        database="db.sqlite",
    )
    assert (settings.login_max_failures, settings.database, settings.bruteforce_hits) == (3, "other.sqlite", 5)
    assert settings.login_window == timedelta(minutes=15)


@pytest.mark.parametrize(("name", "value"), [("MINISOC_SCAN_SYNC", "maybe"), ("MINISOC_PORTSCAN_PORTS", "three")])
def test_invalid_environment_values_are_reported_by_name(name: str, value: str) -> None:
    with pytest.raises(ValueError, match=f"{name} has an invalid value"):
        Settings.load(environ={name: value}, database="db.sqlite")
