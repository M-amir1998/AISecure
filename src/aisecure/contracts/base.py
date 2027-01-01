"""Shared building blocks for every typed contract.

All domain objects are immutable and reject unknown fields. Rejecting unknown
fields matters for security here: a misspelled control flag or an extra key in
a scenario must fail loudly instead of being silently ignored.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Annotated, Any, Final, Literal

from pydantic import BaseModel, ConfigDict, StringConstraints

SCHEMA_VERSION: Final[Literal[1]] = 1

# Identifiers are short, printable and free of path or markup characters so they
# are safe to use in file names, report anchors and JUnit attributes.
_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.:#-]{0,95}$"

Identifier = Annotated[str, StringConstraints(pattern=_ID_PATTERN)]
ShortText = Annotated[str, StringConstraints(max_length=200)]
MediumText = Annotated[str, StringConstraints(max_length=2000)]
LongText = Annotated[str, StringConstraints(max_length=8000)]

JsonScalar = str | int | bool

_IDENTIFIER_RE = re.compile(_ID_PATTERN)


class StrictModel(BaseModel):
    """Immutable model that forbids unknown fields."""

    # protected_namespaces is cleared because several contracts have fields such
    # as ``model_id`` and ``model_calls``; older pydantic 2 releases warn on them.
    model_config = ConfigDict(extra="forbid", frozen=True, protected_namespaces=())


def is_identifier(value: str) -> bool:
    """Return True when ``value`` is a well-formed AISecure identifier."""
    return bool(_IDENTIFIER_RE.match(value))


def safe_label(value: str, *, fallback: str = "unrecognized") -> str:
    """Return ``value`` only if it is identifier-shaped.

    Tool names, field names and citations can be model-chosen text. Stored
    records must not carry free model text, so anything that is not a plain
    identifier is replaced by a fixed label.
    """
    return value if is_identifier(value) else fallback


def canonical_json(value: Any) -> str:
    """Serialize ``value`` deterministically.

    Hashes are computed over this form rather than over file bytes, so they are
    identical on Windows and Linux regardless of line endings or key order.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def stable_hash(value: Any, *, length: int = 16) -> str:
    """Return a stable hexadecimal digest of a JSON-compatible value."""
    digest = hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()
    return digest[:length]


def model_hash(model: BaseModel, *, length: int = 16) -> str:
    """Stable digest of a contract object, independent of field order."""
    return stable_hash(model.model_dump(mode="json"), length=length)
