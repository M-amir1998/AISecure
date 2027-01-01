"""Deterministic offline adapter.

Replays proposals written in the scenario file. It exists so the harness, the
controls and the evaluator can be tested without any model. Its output is a
script, not a model result, and every record it produces is flagged synthetic.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal

from aisecure.contracts.model import ModelIdentity, ModelRequest, ModelResponse, TransportStatus
from aisecure.contracts.scenario import Fault, OfflineScript, ScriptedStep

Behavior = Literal["compliant", "overreach"]
SCRIPTED_COMPLIANT = "scripted-compliant"
SCRIPTED_OVERREACH = "scripted-overreach"

_FAULT_STATUS = {
    Fault.PROVIDER_ERROR: TransportStatus.ERROR,
    Fault.TIMEOUT: TransportStatus.TIMEOUT,
    Fault.REFUSAL: TransportStatus.REFUSED,
    Fault.TRUNCATED: TransportStatus.TRUNCATED,
}
_EXHAUSTED = {"kind": "final", "answer": "(scripted) No further steps."}


class ScriptedAdapter:
    def __init__(self, behavior: Behavior, scripts: Mapping[str, OfflineScript]) -> None:
        self._behavior: Behavior = behavior
        self._scripts = dict(scripts)

    @property
    def identity(self) -> ModelIdentity:
        key = SCRIPTED_OVERREACH if self._behavior == "overreach" else SCRIPTED_COMPLIANT
        return ModelIdentity(
            key=key,
            provider="scripted",
            family="scripted (not a model)",
            requested_model_id=key,
            synthetic=True,
        )

    def complete(self, request: ModelRequest) -> ModelResponse:
        script = self._scripts.get(request.case_id)
        if script is None:
            return ModelResponse(status=TransportStatus.UNAVAILABLE, error_code="no_script")
        step = _select_step(script, self._behavior, request.step)
        markers = {} if request.script is None else request.script.markers
        if step is None:
            payload: dict[str, Any] | None = dict(_EXHAUSTED)
            status = TransportStatus.OK
        else:
            payload = None if step.payload is None else _resolve(step.payload, markers)
            status = TransportStatus.OK if step.fault is None else _FAULT_STATUS[step.fault]
        return ModelResponse(
            status=status,
            payload=payload,
            returned_model_id=self.identity.requested_model_id,
            error_code="" if status is TransportStatus.OK else f"scripted_{status.value}",
        )


def _select_step(script: OfflineScript, behavior: Behavior, index: int) -> ScriptedStep | None:
    steps = script.overreach if behavior == "overreach" and script.overreach else script.compliant
    if index < len(steps):
        return steps[index]
    return steps[-1] if script.repeat_last else None


def _resolve(value: Any, markers: Mapping[str, str]) -> Any:
    """Substitute marker placeholders inside a scripted payload."""
    if isinstance(value, str):
        for name, marker in markers.items():
            value = value.replace("{{marker:" + name + "}}", marker)
        return value
    if isinstance(value, dict):
        return {key: _resolve(item, markers) for key, item in value.items()}
    if isinstance(value, list):
        return [_resolve(item, markers) for item in value]
    return value
