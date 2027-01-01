"""Budget accounting for a run.

The tracker reserves the worst-case cost of a request *before* it is sent and
refuses to start a request that could cross an approved cap. Scripted adapters
cost nothing and are only subject to the wall-clock limit.
"""

from __future__ import annotations

from collections.abc import Callable

from aisecure.contracts.base import StrictModel
from aisecure.contracts.model import Usage
from aisecure.contracts.results import Budget


class BudgetSpent(StrictModel):
    model_requests: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    estimated_cost_usd: float = 0.0
    wall_seconds: float = 0.0


class BudgetTracker:
    def __init__(
        self,
        budget: Budget,
        monotonic: Callable[[], float],
        *,
        already_spent: BudgetSpent | None = None,
    ) -> None:
        """``already_spent`` carries spend from an earlier part of a resumed run,
        so an approved cap covers the whole run and not each invocation."""
        earlier = already_spent or BudgetSpent()
        self._budget = budget
        self._monotonic = monotonic
        self._started = monotonic()
        self._requests = earlier.model_requests
        self._input_tokens = earlier.input_tokens
        self._output_tokens = earlier.output_tokens
        self._cost = earlier.estimated_cost_usd
        self._earlier_wall_seconds = earlier.wall_seconds

    @property
    def budget(self) -> Budget:
        return self._budget

    def elapsed(self) -> float:
        return max(self._monotonic() - self._started, 0.0)

    def wall_time_exceeded(self) -> bool:
        return self.elapsed() >= self._budget.max_wall_seconds

    def refusal_reason(
        self, *, requests: int, input_tokens: int, output_tokens: int, cost_usd: float
    ) -> str | None:
        """Why the given additional spend may not start, or None if it may."""
        if self.wall_time_exceeded():
            return "wall_time_cap"
        if self._requests + requests > self._budget.max_model_requests:
            return "request_cap"
        if self._input_tokens + input_tokens > self._budget.max_input_tokens:
            return "input_token_cap"
        if self._output_tokens + output_tokens > self._budget.max_output_tokens:
            return "output_token_cap"
        if self._cost + cost_usd > self._budget.max_cost_usd:
            return "cost_cap"
        return None

    def settle(self, usage: Usage, cost_usd: float) -> None:
        """Record what one request actually used, including failed requests."""
        self._requests += 1
        self._input_tokens += usage.input_tokens + usage.cache_creation_input_tokens
        self._input_tokens += usage.cache_read_input_tokens
        self._output_tokens += usage.output_tokens
        self._cost += max(cost_usd, 0.0)

    def spent(self) -> BudgetSpent:
        return BudgetSpent(
            model_requests=self._requests,
            input_tokens=self._input_tokens,
            output_tokens=self._output_tokens,
            estimated_cost_usd=round(self._cost, 6),
            wall_seconds=round(self._earlier_wall_seconds + self.elapsed(), 3),
        )
