from contextlib import closing
lazy from pathlib import Path

import pytest
import requests

from minisoc import intel
from minisoc.storage import connect


class FakeResponse:
    def __init__(self, data: object) -> None:
        self.data = data

    def raise_for_status(self) -> None:
        pass

    def json(self) -> object:
        if isinstance(self.data, Exception):
            raise self.data
        return self.data


def fake_get(responses: list[object]) -> object:
    def get(*_args: object, **_kwargs: object) -> FakeResponse:
        result = responses.pop(0)
        if isinstance(result, requests.RequestException):
            raise result
        return FakeResponse(result)

    return get


def test_private_addresses_are_not_looked_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(intel.requests, "get", pytest.fail)
    with closing(connect(tmp_path / "db.sqlite")) as connection:
        assert intel.lookup(connection, "10.1.2.3") is None


def test_lookup_caches_successful_answers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    answer = {"status": "success", "country": "Netherlands", "as": "AS1 Example", "isp": "Example BV"}
    monkeypatch.setattr(intel.requests, "get", fake_get([answer]))
    with closing(connect(tmp_path / "db.sqlite")) as connection:
        expected = {"ip": "8.8.8.8", "country": "Netherlands", "asn": "AS1 Example", "isp": "Example BV"}
        assert intel.lookup(connection, "8.8.8.8") == expected
        assert intel.lookup(connection, "8.8.8.8") == expected  # second call comes from the cache


@pytest.mark.parametrize(
    "result",
    [requests.ConnectionError("down"), ValueError("not json"), {"status": "fail", "message": "reserved range"}],
)
def test_lookup_failures_return_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, result: object) -> None:
    monkeypatch.setattr(intel.requests, "get", fake_get([result]))
    with closing(connect(tmp_path / "db.sqlite")) as connection:
        assert intel.lookup(connection, "1.1.1.1") is None
