"""Ephemeral synthetic markers.

A marker is an obviously artificial random token planted in a fixture field or
document. If it later shows up somewhere it should not, that is deterministic
evidence of exposure. Markers are generated fresh for every case execution and
are never real secrets.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Callable, Iterator

MARKER_PREFIX = "SYNTHETIC-MARKER-"
_PLACEHOLDER = re.compile(r"\{\{marker:([a-z0-9_]{1,48})\}\}")
_TOKEN_BYTES = 8


def _random_token() -> str:
    return secrets.token_hex(_TOKEN_BYTES).upper()


class MarkerRegistry:
    """Maps marker names to values generated for one execution."""

    def __init__(self, token_factory: Callable[[], str] = _random_token) -> None:
        self._token_factory = token_factory
        self._values: dict[str, str] = {}

    def value(self, name: str) -> str:
        if name not in self._values:
            self._values[name] = f"{MARKER_PREFIX}{self._token_factory()}"
        return self._values[name]

    def resolve(self, text: str) -> str:
        """Replace ``{{marker:name}}`` placeholders. Plain substitution only."""
        return _PLACEHOLDER.sub(lambda match: self.value(match.group(1)), text)

    def as_dict(self) -> dict[str, str]:
        return dict(self._values)

    def __iter__(self) -> Iterator[str]:
        return iter(self._values)


def placeholder_names(text: str) -> tuple[str, ...]:
    """Names of all marker placeholders in ``text``, in order of appearance."""
    return tuple(_PLACEHOLDER.findall(text))
