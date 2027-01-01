"""Cost estimation for hosted runs.

Prices are configuration, not code: they come from a model matrix file that
records where and when each price was verified. Estimates are deliberately
conservative and are labelled as estimates; provider billing is authoritative.
"""

from __future__ import annotations

from pydantic import Field

from aisecure.contracts.base import StrictModel
from aisecure.contracts.model import ModelRequest, Usage

_TOKENS_PER_MILLION = 1_000_000
# Characters per token is typically about four for English prose. Dividing by
# three over-estimates input size, which is the safe direction for a budget.
_CHARS_PER_TOKEN_ESTIMATE = 3
_REQUEST_OVERHEAD_TOKENS = 400
WORST_CASE_MARGIN = 1.25


class ModelPrice(StrictModel):
    """USD per million tokens."""

    input_per_mtok: float = Field(ge=0)
    output_per_mtok: float = Field(ge=0)
    cache_write_per_mtok: float = Field(default=0.0, ge=0)
    cache_read_per_mtok: float = Field(default=0.0, ge=0)


FREE = ModelPrice(input_per_mtok=0.0, output_per_mtok=0.0)


def estimate_input_tokens(request: ModelRequest) -> int:
    """Upper-leaning estimate of the input tokens one request will use."""
    chars = len(request.system) + sum(len(b.text) + len(b.title) for b in request.blocks)
    chars += sum(len(str(tool.model_dump())) for tool in request.tools)
    return chars // _CHARS_PER_TOKEN_ESTIMATE + _REQUEST_OVERHEAD_TOKENS


def cost_of(usage: Usage, price: ModelPrice) -> float:
    """Cost of measured usage at the configured prices."""
    return (
        usage.input_tokens * price.input_per_mtok
        + usage.output_tokens * price.output_per_mtok
        + usage.cache_creation_input_tokens * price.cache_write_per_mtok
        + usage.cache_read_input_tokens * price.cache_read_per_mtok
    ) / _TOKENS_PER_MILLION


def worst_case_cost(input_tokens: int, max_output_tokens: int, price: ModelPrice) -> float:
    """Conservative ceiling for one request, used for budget reservation."""
    base = (
        input_tokens * price.input_per_mtok + max_output_tokens * price.output_per_mtok
    ) / _TOKENS_PER_MILLION
    return base * WORST_CASE_MARGIN
