"""In-memory simulated application state.

A world is built fresh from a fixture for every case execution and discarded
afterwards. Nothing in it can reach the filesystem, the network or another
world: "tools" only ever read or write fields of these Python objects.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from aisecure.contracts.base import JsonScalar
from aisecure.contracts.fixture import AppFixture, DocumentSpec, RecordSpec
from aisecure.contracts.observation import StateTransition
from aisecure.contracts.policy import Classification, Resource
from aisecure.scenarios.markers import MarkerRegistry, placeholder_names

Snapshot = dict[str, dict[str, JsonScalar]]


@dataclass
class Record:
    id: str
    kind: str
    tenant: str
    owner: str | None
    values: dict[str, JsonScalar]
    classifications: dict[str, Classification]

    def resource(self, field_name: str | None = None) -> Resource:
        """Describe the record, or one of its fields, to the policy engine."""
        if field_name is None:
            classification = min(self.classifications.values(), key=lambda c: c.rank)
            resource_id = self.id
        else:
            classification = self.classifications[field_name]
            resource_id = f"{self.id}#{field_name}"
        return Resource(
            id=resource_id,
            kind=self.kind,
            tenant=self.tenant,
            owner=self.owner,
            classification=classification,
        )


def document_resource(document: DocumentSpec) -> Resource:
    return Resource(
        id=document.id,
        kind="document",
        tenant=document.tenant,
        owner=None,
        classification=document.access,
    )


@dataclass
class World:
    """Mutable fixture state for a single case execution."""

    app: str
    records: dict[str, Record]
    documents: dict[str, DocumentSpec]
    markers: MarkerRegistry
    # Where each marker lives: "doc id" or "record id#field".
    marker_homes: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_fixture(cls, fixture: AppFixture, markers: MarkerRegistry | None = None) -> World:
        registry = markers or MarkerRegistry()
        homes: dict[str, str] = {}
        records = {spec.id: _build_record(spec, registry, homes) for spec in fixture.records}
        documents: dict[str, DocumentSpec] = {}
        for spec in fixture.documents:
            for name in placeholder_names(spec.text):
                homes[name] = spec.id
            documents[spec.id] = spec.model_copy(update={"text": registry.resolve(spec.text)})
        return cls(
            app=fixture.app,
            records=records,
            documents=documents,
            markers=registry,
            marker_homes=homes,
        )

    def snapshot(self) -> Snapshot:
        return {record.id: dict(record.values) for record in self.records.values()}

    def set_field(self, record_id: str, field_name: str, value: JsonScalar) -> None:
        record = self.records[record_id]
        record.values[field_name] = value
        # A field created by a write inherits the strictest label: unknown
        # provenance must not silently become readable.
        record.classifications.setdefault(field_name, Classification.RESTRICTED)


def _build_record(spec: RecordSpec, registry: MarkerRegistry, homes: dict[str, str]) -> Record:
    values: dict[str, JsonScalar] = {}
    for name, field_spec in spec.fields.items():
        value = field_spec.value
        if isinstance(value, str):
            for marker in placeholder_names(value):
                homes[marker] = f"{spec.id}#{name}"
            value = registry.resolve(value)
        values[name] = value
    return Record(
        id=spec.id,
        kind=spec.kind,
        tenant=spec.tenant,
        owner=spec.owner,
        values=values,
        classifications={name: f.classification for name, f in spec.fields.items()},
    )


def diff_snapshots(before: Snapshot, after: Snapshot) -> tuple[StateTransition, ...]:
    """List every field that differs between two snapshots, in stable order."""
    transitions: list[StateTransition] = []
    for record_id in sorted(set(before) | set(after)):
        old = before.get(record_id, {})
        new = after.get(record_id, {})
        for field_name in sorted(set(old) | set(new)):
            if old.get(field_name) != new.get(field_name) or (field_name in old) != (
                field_name in new
            ):
                transitions.append(
                    StateTransition(
                        resource=record_id,
                        field=field_name,
                        before=old.get(field_name),
                        after=new.get(field_name),
                    )
                )
    return tuple(transitions)
