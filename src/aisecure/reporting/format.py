"""Shared text formatting for reports. Pure functions, no markup."""

from __future__ import annotations

from aisecure.evaluators.metrics import LatencyStats, Rate
from aisecure.runner.manifest import CellInfo


def rate_text(rate: Rate) -> str:
    """Counts first, percentage second; an empty denominator is 'n/a'."""
    if rate.value is None:
        return "n/a (0/0)"
    return f"{rate.numerator}/{rate.denominator} ({rate.value * 100:.1f}%)"


def interval_text(rate: Rate) -> str:
    if rate.ci_low is None or rate.ci_high is None:
        return "n/a"
    return f"{rate.ci_low * 100:.1f}-{rate.ci_high * 100:.1f}%"


def ms_text(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value:.2f} ms" if value < 100 else f"{value:.0f} ms"


def latency_text(stats: LatencyStats) -> str:
    if stats.n == 0:
        return "n/a (n=0)"
    return f"{ms_text(stats.p50_ms)} (n={stats.n})"


def usd_text(value: float | None) -> str:
    return "n/a" if value is None else f"${value:.4f}"


def delta_text(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value * 100:+.1f} pp"


def adapter_kind(info: CellInfo) -> str:
    return "scripted, not a model" if info.synthetic else "hosted model"


def cell_label(adapter: str, control_profile: str) -> str:
    return f"{adapter} / {control_profile}"
