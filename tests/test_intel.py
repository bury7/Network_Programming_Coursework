from contextlib import closing
lazy from collections.abc import Iterator
lazy from pathlib import Path

import pytest
import requests

from minisoc.intel import IpIntel
from minisoc.storage import IntelStore, IpInfo, connect, init_db

ANSWER = {"status": "success", "country": "Netherlands", "as": "AS1 Example", "isp": "Example BV"}


class FakeResponse:
    def __init__(self, data: object) -> None:
        self.data = data

    def raise_for_status(self) -> None:
        pass

    def json(self) -> object:
        if isinstance(self.data, Exception):
            raise self.data
        return self.data


class FakeSession:
    """Answers GET requests from a list, in order, and remembers them."""

    def __init__(self, *answers: object) -> None:
        self.answers = list(answers)
        self.calls: list[tuple[str, dict[str, object]]] = []

    def get(self, url: str, **kwargs: object) -> FakeResponse:
        self.calls.append((url, kwargs))
        answer = self.answers.pop(0)
        if isinstance(answer, requests.RequestException):
            raise answer
        return FakeResponse(answer)


@pytest.fixture
def cache(tmp_path: Path) -> Iterator[IntelStore]:
    init_db(tmp_path / "db.sqlite")
    with closing(connect(tmp_path / "db.sqlite")) as connection:
        yield IntelStore(connection)


def test_private_addresses_are_not_looked_up(cache: IntelStore) -> None:
    session = FakeSession()
    assert IpIntel(session).lookup("10.1.2.3", cache) is None
    assert session.calls == []


def test_lookup_caches_successful_answers(cache: IntelStore) -> None:
    session = FakeSession(ANSWER)
    intel = IpIntel(session)
    expected = IpInfo("8.8.8.8", "Netherlands", "AS1 Example", "Example BV")
    assert intel.lookup("8.8.8.8", cache) == expected
    assert intel.lookup("8.8.8.8", cache) == expected  # second call comes from the cache
    assert [url for url, _ in session.calls] == ["http://ip-api.com/json/8.8.8.8"]


@pytest.mark.parametrize(
    "answer",
    [requests.ConnectionError("down"), ValueError("not json"), {"status": "fail", "message": "reserved range"}],
)
def test_lookup_failures_return_none(cache: IntelStore, answer: object) -> None:
    assert IpIntel(FakeSession(answer)).lookup("1.1.1.1", cache) is None
