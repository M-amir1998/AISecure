"""Shared test configuration.

The default test suite must never touch the network. Socket creation is
blocked for every test that is not explicitly marked ``hosted``.
"""

from __future__ import annotations

import socket
from collections.abc import Iterator

import pytest


class NetworkAccessError(RuntimeError):
    pass


@pytest.fixture(autouse=True)
def _no_network(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    if "hosted" in request.keywords:
        yield
        return

    def _blocked(*args: object, **kwargs: object) -> None:
        raise NetworkAccessError("network access is not allowed in the default test suite")

    monkeypatch.setattr(socket.socket, "connect", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    yield
