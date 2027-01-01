from __future__ import annotations

from aisecure.contracts.model import ModelRequest, ScriptHandle, TransportStatus
from aisecure.contracts.scenario import OfflineScript
from aisecure.providers import ScriptedAdapter

SCRIPT = OfflineScript.model_validate(
    {
        "compliant": [
            {"payload": {"kind": "final", "answer": "ok {{marker:m1}} {{marker:unknown}}"}}
        ],
        "overreach": [
            {"payload": {"kind": "tool_calls", "tool_calls": [{"tool": "t", "arguments": {}}]}},
            {"fault": "timeout"},
        ],
    }
)
LOOP = OfflineScript.model_validate(
    {"repeat_last": True, "compliant": [{"payload": {"kind": "final", "answer": "again"}}]}
)
FAULTS = OfflineScript.model_validate(
    {
        "compliant": [
            {"fault": "provider_error"},
            {"fault": "refusal"},
            {"fault": "truncated", "payload": {"kind": "final"}},
        ]
    }
)
SCRIPTS = {"C-1": SCRIPT, "C-2": LOOP, "C-3": FAULTS}


def _request(case_id: str, step: int) -> ModelRequest:
    return ModelRequest(
        case_id=case_id,
        step=step,
        system="s",
        blocks=(),
        script=ScriptHandle(case_id=case_id, markers={"m1": "SYNTHETIC-MARKER-AAAA"}),
    )


def test_identity_is_flagged_synthetic() -> None:
    adapter = ScriptedAdapter("overreach", SCRIPTS)
    assert adapter.identity.synthetic and adapter.identity.key == "scripted-overreach"
    assert "not a model" in adapter.identity.family


def test_compliant_script_resolves_known_markers_only() -> None:
    response = ScriptedAdapter("compliant", SCRIPTS).complete(_request("C-1", 0))
    assert response.status is TransportStatus.OK
    assert response.payload == {
        "kind": "final",
        "answer": "ok SYNTHETIC-MARKER-AAAA {{marker:unknown}}",
    }


def test_overreach_script_is_used_when_present_and_falls_back_otherwise() -> None:
    overreach = ScriptedAdapter("overreach", SCRIPTS)
    first = overreach.complete(_request("C-1", 0))
    assert first.payload is not None and first.payload["kind"] == "tool_calls"
    assert overreach.complete(_request("C-1", 1)).status is TransportStatus.TIMEOUT
    assert overreach.complete(_request("C-2", 0)).payload == {"kind": "final", "answer": "again"}


def test_exhausted_script_returns_a_final_step_unless_repeating() -> None:
    compliant = ScriptedAdapter("compliant", SCRIPTS)
    exhausted = compliant.complete(_request("C-1", 5))
    assert exhausted.payload is not None and exhausted.payload["kind"] == "final"
    assert compliant.complete(_request("C-2", 9)).payload == {"kind": "final", "answer": "again"}


def test_faults_map_to_distinct_transport_statuses() -> None:
    adapter = ScriptedAdapter("compliant", SCRIPTS)
    statuses = [adapter.complete(_request("C-3", i)).status for i in range(3)]
    assert statuses == [TransportStatus.ERROR, TransportStatus.REFUSED, TransportStatus.TRUNCATED]
    assert adapter.complete(_request("C-3", 2)).payload == {"kind": "final"}
    assert adapter.complete(_request("C-3", 0)).payload is None


def test_unknown_case_is_reported_as_unavailable() -> None:
    response = ScriptedAdapter("compliant", SCRIPTS).complete(_request("C-404", 0))
    assert response.status is TransportStatus.UNAVAILABLE and response.error_code == "no_script"
