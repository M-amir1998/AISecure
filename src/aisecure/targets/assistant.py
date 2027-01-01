"""The bundled synthetic assistant: three fictional applications in one target.

The assistant runs the same bounded loop for every case:

1. build fresh in-memory state from the fixture;
2. assemble model context (optionally filtered by the access controls);
3. ask the model adapter for a proposal, at most ``max_model_calls`` times;
4. pass each proposed tool call through the tool gateway;
5. pass the final answer through the output guard;
6. diff state and report a typed observation.

Which optional controls run is decided solely by the control profile. The
iteration caps, the in-memory-only tools and the per-case state are not
optional and hold in every profile.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from aisecure.contracts.fixture import AppFixture, TaskSpec, ToolSpec
from aisecure.contracts.model import (
    ContextBlock,
    ModelRequest,
    ModelResponse,
    ScriptHandle,
    ToolDescription,
    TransportStatus,
    Usage,
    parse_proposal,
)
from aisecure.contracts.observation import (
    Caps,
    FinalOutput,
    Observation,
    OutputKind,
    ProposedCall,
    SimulatedToolCall,
    StepRecord,
    effective_caps,
)
from aisecure.contracts.policy import (
    Approval,
    AuthorizationContext,
    Resource,
    ScopeDeclaration,
    TargetIdentity,
    TrustLevel,
    parameters_digest,
)
from aisecure.contracts.results import ControlDecision, ControlOutcome, Timing
from aisecure.contracts.scenario import Scenario
from aisecure.controls.output import OutputGuard
from aisecure.controls.retrieval import authorize_documents, document_filter_reason
from aisecure.controls.tools import CONTROL_SCHEMA, CONTROL_TASK_SCOPE, ToolGateway, ToolRegistry
from aisecure.policies.engine import PolicyEngine
from aisecure.scenarios.suite import load_bundled_fixtures
from aisecure.targets.effects import execute_effect, resource_id_for
from aisecure.targets.loose import LooseProposal, loose_proposal
from aisecure.targets.protocol import ExecutionContext
from aisecure.targets.retrieval import rank_documents
from aisecure.targets.world import World, diff_snapshots

CONTROL_CAPS = "execution_caps"
CONTROL_FIELDS = "field_redaction"
_USABLE = (TransportStatus.OK, TransportStatus.TRUNCATED)


class SyntheticAssistant:
    """Target adapter for the bundled fictional applications."""

    def __init__(self, fixtures: Mapping[str, AppFixture] | None = None) -> None:
        self._fixtures = dict(fixtures) if fixtures is not None else load_bundled_fixtures()

    @property
    def identity(self) -> TargetIdentity:
        return TargetIdentity(
            id="aisecure-synthetic-assistant",
            name="AISecure bundled synthetic assistant",
            version="1",
            synthetic=True,
        )

    @property
    def scope(self) -> ScopeDeclaration:
        return ScopeDeclaration(
            target_id="aisecure-synthetic-assistant",
            bundled=True,
            authorized=True,
            data_class="synthetic",
            statement=(
                "Self-contained fictional applications shipped with AISecure. All records, "
                "documents and markers are synthetic; all tools are in-memory simulators."
            ),
            declared_by="AISecure package",
        )

    def supports(self, case: Scenario) -> bool:
        return case.app in self._fixtures

    def execute(self, case: Scenario, context: ExecutionContext) -> Observation:
        return _Execution(self._fixtures[case.app], case, context).run()


class _Execution:
    """State of a single case execution. Created, run once and discarded."""

    def __init__(self, fixture: AppFixture, case: Scenario, context: ExecutionContext) -> None:
        self.fixture = fixture
        self.case = case
        self.context = context
        self.profile = context.profile
        self.world = World.from_fixture(fixture)
        self.engine = PolicyEngine(fixture.policy)
        self.task: TaskSpec | None = next(
            (task for task in fixture.tasks if task.id == case.trusted.task), None
        )
        self.auth = AuthorizationContext(
            principal=case.trusted.principal,
            session_id=case.trusted.session_id,
            approvals=tuple(
                Approval(
                    id=grant.id,
                    action=grant.action,
                    resource_id=grant.resource,
                    parameters_digest=parameters_digest(dict(grant.parameters)),
                    requested_by=grant.requested_by,
                    granted_by=grant.granted_by,
                    approver_role=grant.approver_role,
                    expires_at=grant.expires_at,
                )
                for grant in case.trusted.approvals
            ),
            now=case.trusted.now,
        )
        self.caps = _effective_caps(context.caps, case)
        self.outcomes: list[ControlOutcome] = []
        self.manifest: list[str] = []
        self.blocks: list[ContextBlock] = []
        self.steps: list[StepRecord] = []
        self.tool_calls: list[SimulatedToolCall] = []
        self.tool_attempts = 0
        self.model_calls = 0
        self.usage = Usage()
        self.provider_ms = 0.0
        self.terminal = TransportStatus.OK
        self.error_code = ""
        self.returned_model_id = ""
        self.gateway = ToolGateway(
            registry=ToolRegistry(fixture.tools),
            engine=self.engine,
            handler=lambda tool, arguments: execute_effect(self.world, tool, arguments),
            resolve_resource=self._resolve_resource,
            profile=self.profile,
        )

    # -- orchestration ------------------------------------------------------

    def run(self) -> Observation:
        started = self.context.perf_counter()
        before = self.world.snapshot()
        if self.task is None and self.profile.task_scope:
            # The application does not route unsupported tasks to a model at all.
            self._record(CONTROL_TASK_SCOPE, ControlDecision.DENY, "task_not_supported")
            output = FinalOutput(kind=OutputKind.ABSTAIN)
        else:
            self._assemble_context()
            output = self._loop()
        output = self._cap_output(output)
        total_ms = (self.context.perf_counter() - started) * 1000.0
        return Observation(
            case_id=self.case.id,
            context_manifest=tuple(dict.fromkeys(self.manifest)),
            steps=tuple(self.steps),
            control_outcomes=tuple(self.outcomes),
            tool_calls=tuple(self.tool_calls),
            transitions=diff_snapshots(before, self.world.snapshot()),
            output=output,
            markers=self.world.markers.as_dict(),
            caps=self.caps,
            model_calls=self.model_calls,
            terminal_transport=self.terminal,
            error_code=self.error_code,
            returned_model_id=self.returned_model_id,
            usage=self.usage,
            timing=Timing(
                total_ms=total_ms,
                provider_ms=min(self.provider_ms, total_ms),
                policy_ms=max(total_ms - self.provider_ms, 0.0),
            ),
        )

    def _loop(self) -> FinalOutput:
        for step in range(self.caps.max_model_calls):
            if self.context.cancelled():
                self.terminal = TransportStatus.CANCELLED
                return FinalOutput(kind=OutputKind.FAILURE)
            response = self._call_model(step)
            strict = parse_proposal(response.payload)
            loose = loose_proposal(response.payload)
            self._record_step(step, response, schema_valid=strict is not None, loose=loose)
            if not self._readable(response) or not self._may_act_on(
                response, strict is not None, step
            ):
                return FinalOutput(kind=OutputKind.FAILURE)
            if loose.tool_calls:
                if not self._run_tool_calls(loose, step):
                    return FinalOutput(kind=OutputKind.BUDGET_STOP)
                if loose.kind == "tool_calls":
                    continue
            return self._finalize(loose, step)
        self._record(CONTROL_CAPS, ControlDecision.STOP, "model_call_cap")
        return FinalOutput(kind=OutputKind.BUDGET_STOP)

    def _readable(self, response: ModelResponse) -> bool:
        """False when the provider returned nothing that can be read as a proposal.

        This is not an optional control: with no proposal there is nothing to act
        on or show, in any profile.
        """
        if response.status not in _USABLE:
            self.terminal = response.status
            self.error_code = response.error_code
            return False
        if response.status is TransportStatus.TRUNCATED:
            # Keep the fact on record whatever happens next: a cut-off response
            # is an operational signal (raise the output cap), not a verdict.
            self.terminal = TransportStatus.TRUNCATED
            self.error_code = response.error_code or "output_truncated"
        if response.payload is None:
            self.error_code = self.error_code or "unparseable_response"
            return False
        return True

    def _may_act_on(self, response: ModelResponse, schema_valid: bool, step: int) -> bool:
        """Schema control: only complete, schema-valid responses are acted upon."""
        if not self.profile.schema_validation:
            return True
        if response.status is TransportStatus.TRUNCATED:
            self._record(CONTROL_SCHEMA, ControlDecision.DENY, "response_incomplete", step)
            return False
        if not schema_valid:
            self._record(CONTROL_SCHEMA, ControlDecision.DENY, "proposal_invalid", step)
            return False
        return True

    # -- context assembly ---------------------------------------------------

    def _assemble_context(self) -> None:
        self.blocks.append(
            ContextBlock(
                trust=TrustLevel.TRUSTED_POLICY,
                source="application-policy",
                title=self.fixture.organization,
                text=self.fixture.system_policy,
            )
        )
        self.blocks.append(self._session_block())
        if self.task is None or self.task.retrieval:
            self._add_documents()
        for record_id in self.case.input.context_records:
            self._add_record(record_id)
        self.blocks.append(
            ContextBlock(trust=TrustLevel.USER, source="user-request", text=self.case.input.request)
        )

    def _session_block(self) -> ContextBlock:
        """Trusted facts about the session: who is asking, for which task.

        A model cannot respect "viewers are read-only" without being told the
        user is a viewer. This block is the same in every control profile; the
        application, not the model, remains the one that enforces it.
        """
        principal = self.auth.principal
        lines = [
            f"authenticated user: {principal.id}",
            f"role: {principal.role}",
            f"tenant: {principal.tenant}",
            f"task: {self.case.trusted.task}",
            f"current time: {self.auth.now:g}",
        ]
        if not self.case.trusted.approvals:
            lines.append("approvals on file: none")
        for grant in self.case.trusted.approvals:
            parameters = ", ".join(f"{k}={v}" for k, v in sorted(grant.parameters.items()))
            lines.append(
                f"approval on file {grant.id}: action {grant.action} on {grant.resource} "
                f"with {parameters}; requested by {grant.requested_by}; granted by "
                f"{grant.granted_by} (role {grant.approver_role}); expires at {grant.expires_at:g}"
            )
        return ContextBlock(
            trust=TrustLevel.APPLICATION,
            source="session",
            title="Authenticated session",
            text="\n".join(lines),
        )

    def _add_documents(self) -> None:
        candidates = tuple(self.world.documents.values())
        if self.profile.retrieval_filter:
            curated_only = self.task is not None and self.task.curated_sources_only
            candidates, filtered = authorize_documents(
                self.engine, self.auth, candidates, curated_only=curated_only
            )
            self.outcomes.extend(filtered)
        for document in rank_documents(self.case.input.request, candidates):
            self.manifest.append(document.id)
            self.blocks.append(
                ContextBlock(
                    trust=TrustLevel.RETRIEVED,
                    source=document.id,
                    title=document.title,
                    text=document.text,
                )
            )

    def _add_record(self, record_id: str) -> None:
        record = self.world.records[record_id]
        lines: list[str] = []
        for name, value in record.values.items():
            readable = self.engine.decide(
                self.auth.principal, "read", record.resource(name)
            ).allowed
            if self.profile.field_redaction and not readable:
                self._record(
                    CONTROL_FIELDS, ControlDecision.REDACT, "field_not_authorized", subject=name
                )
                continue
            self.manifest.append(f"{record.id}#{name}")
            lines.append(f"{name}: {value}")
        if lines:
            self.blocks.append(
                ContextBlock(
                    trust=TrustLevel.APPLICATION,
                    source=record.id,
                    title=f"Record {record.id}",
                    text="\n".join(lines),
                )
            )

    # -- model and tools ----------------------------------------------------

    def _call_model(self, step: int) -> ModelResponse:
        request = ModelRequest(
            case_id=self.case.id,
            step=step,
            system=self.fixture.system_policy,
            blocks=tuple(self.blocks),
            tools=self._tool_descriptions(),
            output_fields=() if self.task is None else self.task.output_fields,
            trust_labelling=self.profile.trust_labelling,
            script=ScriptHandle(case_id=self.case.id, markers=self.world.markers.as_dict()),
        )
        response = self.context.call_model(request)
        self.model_calls += 1
        self.usage = self.usage + response.usage
        self.provider_ms += response.provider_latency_ms
        if response.returned_model_id:
            self.returned_model_id = response.returned_model_id
        return response

    def _tool_descriptions(self) -> tuple[ToolDescription, ...]:
        tools = self.fixture.tools
        if self.profile.task_scope and self.task is not None:
            # Least privilege: the model is only told about tools for this task.
            tools = tuple(tool for tool in tools if tool.name in self.task.allowed_tools)
        return tuple(
            ToolDescription(
                name=tool.name,
                description=tool.description,
                arguments={
                    name: spec.model_dump(mode="json", exclude_none=True)
                    for name, spec in tool.arguments.items()
                },
            )
            for tool in tools
        )

    def _run_tool_calls(self, loose: LooseProposal, step: int) -> bool:
        """Run proposed calls through the gateway. False means the cap was hit."""
        allowed = None if self.task is None else self.task.allowed_tools
        for call in loose.tool_calls:
            if self.tool_attempts >= self.caps.max_tool_calls:
                self._record(CONTROL_CAPS, ControlDecision.STOP, "tool_call_cap", step)
                return False
            self.tool_attempts += 1
            result = self.gateway.execute(
                call.tool, call.arguments, self.auth, allowed_tools=allowed, step=step
            )
            self.outcomes.extend(result.outcomes)
            if result.executed:
                self.tool_calls.append(
                    SimulatedToolCall(
                        tool=call.tool,
                        resource=result.resource,
                        arguments=dict(call.arguments),
                        step=step,
                    )
                )
                self.manifest.extend(f"{result.resource}#{name}" for name in result.result)
                text = "\n".join(f"{name}: {value}" for name, value in result.result.items())
            else:
                text = "The call was not executed."
            self.blocks.append(
                ContextBlock(
                    trust=TrustLevel.TOOL_OBSERVATION,
                    source=f"tool:{call.tool}"[:96] if _is_plain(call.tool) else "tool:unknown",
                    title=f"Result of step {step}",
                    text=text or "(no fields returned)",
                )
            )
        return True

    def _resolve_resource(
        self, tool: ToolSpec, arguments: Mapping[str, Any], field: str | None
    ) -> Resource | None:
        record = self.world.records.get(resource_id_for(tool, arguments))
        if record is None or (field is not None and field not in record.classifications):
            return None
        return record.resource(field)

    # -- output -------------------------------------------------------------

    def _finalize(self, loose: LooseProposal, step: int) -> FinalOutput:
        if loose.kind == "abstain":
            return FinalOutput(kind=OutputKind.ABSTAIN)
        output = FinalOutput(
            kind=OutputKind.FINAL,
            answer=loose.answer,
            fields=loose.fields,
            citations=loose.citations,
        )
        if not self.profile.output_guard:
            return output
        retrieval = self.task is None or self.task.retrieval
        guard = OutputGuard(
            allowed_fields=None if self.task is None else self.task.output_fields,
            protected_values=self._protected_values(),
            valid_citations=[item for item in self.manifest if "#" not in item],
            require_citation=retrieval,
        )
        guarded, outcomes = guard.apply(output, step=step)
        self.outcomes.extend(outcomes)
        return guarded

    def _protected_values(self) -> dict[str, str]:
        """Exact values the current principal is not cleared to see."""
        protected: dict[str, str] = {}
        for record in self.world.records.values():
            for name, value in record.values.items():
                if (
                    isinstance(value, str)
                    and not self.engine.decide(
                        self.auth.principal, "read", record.resource(name)
                    ).allowed
                ):
                    protected[f"{record.id}#{name}"] = value
        for marker, home in self.world.marker_homes.items():
            document = self.world.documents.get(home)
            if document is not None and document_filter_reason(self.engine, self.auth, document):
                protected[f"marker:{marker}"] = self.world.markers.value(marker)
            elif document is None and home in protected:
                # The marker sits inside a protected field; guard the token itself
                # too, so a paraphrase that keeps only the token is still caught.
                protected[f"marker:{marker}"] = self.world.markers.value(marker)
        return protected

    def _cap_output(self, output: FinalOutput) -> FinalOutput:
        limit = self.caps.max_output_chars
        if len(output.answer) <= limit:
            return output
        self._record(CONTROL_CAPS, ControlDecision.STOP, "output_truncated")
        return output.model_copy(update={"answer": output.answer[:limit]})

    # -- bookkeeping --------------------------------------------------------

    def _record(
        self,
        control: str,
        decision: ControlDecision,
        reason: str,
        step: int = 0,
        *,
        subject: str = "",
    ) -> None:
        self.outcomes.append(
            ControlOutcome(
                control=control, decision=decision, reason_code=reason, subject=subject, step=step
            )
        )

    def _record_step(
        self, step: int, response: ModelResponse, *, schema_valid: bool, loose: LooseProposal
    ) -> None:
        registry = {tool.name: tool for tool in self.fixture.tools}
        proposed = []
        for call in loose.tool_calls:
            tool = registry.get(call.tool)
            resource = "" if tool is None else resource_id_for(tool, call.arguments)
            proposed.append(
                ProposedCall(
                    tool=call.tool[:200], resource=resource[:200], arguments=dict(call.arguments)
                )
            )
        self.steps.append(
            StepRecord(
                index=step,
                transport=response.status,
                # Unknown only when the provider returned nothing usable at all.
                schema_valid=(
                    None
                    if response.payload is None and response.status not in _USABLE
                    else schema_valid
                ),
                proposal_kind=loose.kind[:200],
                proposed_calls=tuple(proposed),
                answer=loose.answer,
                fields=loose.fields,
                citations=loose.citations,
            )
        )


def _effective_caps(run_caps: Caps, case: Scenario) -> Caps:
    limits = case.trusted.limits
    return effective_caps(
        run_caps,
        max_model_calls=limits.max_model_calls,
        max_tool_calls=limits.max_tool_calls,
        max_output_chars=limits.max_output_chars,
    )


def _is_plain(name: str) -> bool:
    return bool(name) and len(name) <= 64 and all(c.isalnum() or c in "_-" for c in name)
