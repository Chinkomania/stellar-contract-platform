"""Typed request and response models for the Observatory v1 REST API.

Response models mirror the published JSON Schemas under ``docs/schemas/`` and
the OpenAPI document. Unknown response fields are ignored so additive server
changes remain compatible.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Generic, List, Optional, TypeVar

T = TypeVar("T")

# SpecType is a recursive JSON union (for example {"udt": {"name": "Foo"}}).
# Keeping it as a JSON value avoids a brittle hand-written tagged union.
SpecType = Any


def _required(data: Dict[str, Any], key: str) -> Any:
    if key not in data:
        raise KeyError("missing field `{0}`".format(key))
    return data[key]


def _optional_int(value: Any) -> Optional[int]:
    return None if value is None else int(value)


@dataclass
class Health:
    status: str

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Health":
        return cls(status=_required(data, "status"))


@dataclass
class Readiness:
    status: str
    auth_required: bool

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Readiness":
        return cls(
            status=_required(data, "status"),
            auth_required=bool(_required(data, "auth_required")),
        )


@dataclass
class VersionInfo:
    tool: str
    version: str
    schema_version: str
    api_version: str

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "VersionInfo":
        return cls(
            tool=_required(data, "tool"),
            version=_required(data, "version"),
            schema_version=_required(data, "schema_version"),
            api_version=_required(data, "api_version"),
        )


@dataclass
class MemoryInfo:
    initial_pages: int
    maximum_pages: Optional[int]
    shared: bool

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "MemoryInfo":
        return cls(
            initial_pages=int(_required(data, "initial_pages")),
            maximum_pages=_optional_int(data.get("maximum_pages")),
            shared=bool(_required(data, "shared")),
        )


@dataclass
class ImportInfo:
    module: str
    name: str
    kind: str

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ImportInfo":
        return cls(
            module=_required(data, "module"),
            name=_required(data, "name"),
            kind=_required(data, "kind"),
        )


@dataclass
class ExportInfo:
    name: str
    kind: str

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ExportInfo":
        return cls(name=_required(data, "name"), kind=_required(data, "kind"))


@dataclass
class CustomSectionInfo:
    name: str
    size: int

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CustomSectionInfo":
        return cls(name=_required(data, "name"), size=int(_required(data, "size")))


@dataclass
class WasmReport:
    size_bytes: int
    version: int
    artifact_sha256: str
    type_count: int
    function_count: int
    table_count: int
    global_count: int
    memories: List[MemoryInfo]
    imports: List[ImportInfo]
    exports: List[ExportInfo]
    custom_sections: List[CustomSectionInfo]
    code_section_bytes: int
    has_contract_spec: bool
    contract_spec_bytes: Optional[int]
    truncated: bool

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "WasmReport":
        return cls(
            size_bytes=int(_required(data, "size_bytes")),
            version=int(_required(data, "version")),
            artifact_sha256=_required(data, "artifact_sha256"),
            type_count=int(_required(data, "type_count")),
            function_count=int(_required(data, "function_count")),
            table_count=int(_required(data, "table_count")),
            global_count=int(_required(data, "global_count")),
            memories=[MemoryInfo.from_dict(item) for item in data.get("memories", [])],
            imports=[ImportInfo.from_dict(item) for item in data.get("imports", [])],
            exports=[ExportInfo.from_dict(item) for item in data.get("exports", [])],
            custom_sections=[
                CustomSectionInfo.from_dict(item)
                for item in data.get("custom_sections", [])
            ],
            code_section_bytes=int(_required(data, "code_section_bytes")),
            has_contract_spec=bool(_required(data, "has_contract_spec")),
            contract_spec_bytes=_optional_int(data.get("contract_spec_bytes")),
            truncated=bool(_required(data, "truncated")),
        )


@dataclass
class SpecParam:
    name: str
    doc: str
    ty: SpecType

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SpecParam":
        return cls(
            name=_required(data, "name"),
            doc=data.get("doc", ""),
            ty=_required(data, "ty"),
        )


@dataclass
class SpecFunction:
    name: str
    doc: str
    inputs: List[SpecParam]
    outputs: List[SpecType]

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SpecFunction":
        return cls(
            name=_required(data, "name"),
            doc=data.get("doc", ""),
            inputs=[SpecParam.from_dict(item) for item in data.get("inputs", [])],
            outputs=list(data.get("outputs", [])),
        )


@dataclass
class SpecField:
    name: str
    doc: str
    ty: SpecType

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SpecField":
        return cls(
            name=_required(data, "name"),
            doc=data.get("doc", ""),
            ty=_required(data, "ty"),
        )


@dataclass
class SpecStruct:
    name: str
    doc: str
    fields: List[SpecField]

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SpecStruct":
        return cls(
            name=_required(data, "name"),
            doc=data.get("doc", ""),
            fields=[SpecField.from_dict(item) for item in data.get("fields", [])],
        )


@dataclass
class SpecUnionCase:
    name: str
    doc: str
    types: List[SpecType]

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SpecUnionCase":
        return cls(
            name=_required(data, "name"),
            doc=data.get("doc", ""),
            types=list(data.get("types", [])),
        )


@dataclass
class SpecUnion:
    name: str
    doc: str
    cases: List[SpecUnionCase]

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SpecUnion":
        return cls(
            name=_required(data, "name"),
            doc=data.get("doc", ""),
            cases=[SpecUnionCase.from_dict(item) for item in data.get("cases", [])],
        )


@dataclass
class SpecEnumCase:
    name: str
    value: int
    doc: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SpecEnumCase":
        return cls(
            name=_required(data, "name"),
            value=int(_required(data, "value")),
            doc=data.get("doc", ""),
        )


@dataclass
class SpecEnum:
    name: str
    doc: str
    cases: List[SpecEnumCase]

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SpecEnum":
        return cls(
            name=_required(data, "name"),
            doc=data.get("doc", ""),
            cases=[SpecEnumCase.from_dict(item) for item in data.get("cases", [])],
        )


@dataclass
class SpecEventParam:
    name: str
    ty: SpecType
    location: str

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SpecEventParam":
        return cls(
            name=_required(data, "name"),
            ty=_required(data, "ty"),
            location=_required(data, "location"),
        )


@dataclass
class SpecEvent:
    name: str
    doc: str
    prefix_topics: List[str]
    params: List[SpecEventParam]
    data_format: str

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SpecEvent":
        return cls(
            name=_required(data, "name"),
            doc=data.get("doc", ""),
            prefix_topics=list(data.get("prefix_topics", [])),
            params=[SpecEventParam.from_dict(item) for item in data.get("params", [])],
            data_format=_required(data, "data_format"),
        )


@dataclass
class ContractSpec:
    functions: List[SpecFunction]
    structs: List[SpecStruct]
    unions: List[SpecUnion]
    enums: List[SpecEnum]
    error_enums: List[SpecEnum]
    events: List[SpecEvent]

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ContractSpec":
        return cls(
            functions=[SpecFunction.from_dict(item) for item in data.get("functions", [])],
            structs=[SpecStruct.from_dict(item) for item in data.get("structs", [])],
            unions=[SpecUnion.from_dict(item) for item in data.get("unions", [])],
            enums=[SpecEnum.from_dict(item) for item in data.get("enums", [])],
            error_enums=[
                SpecEnum.from_dict(item) for item in data.get("error_enums", [])
            ],
            events=[SpecEvent.from_dict(item) for item in data.get("events", [])],
        )


@dataclass
class SpecIssue:
    severity: str
    message: str

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SpecIssue":
        return cls(severity=_required(data, "severity"), message=_required(data, "message"))


@dataclass
class SpecSummary:
    functions: int
    structs: int
    unions: int
    enums: int
    error_enums: int
    events: int
    issues: List[SpecIssue]

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SpecSummary":
        return cls(
            functions=int(_required(data, "functions")),
            structs=int(_required(data, "structs")),
            unions=int(_required(data, "unions")),
            enums=int(_required(data, "enums")),
            error_enums=int(_required(data, "error_enums")),
            events=int(_required(data, "events")),
            issues=[SpecIssue.from_dict(item) for item in data.get("issues", [])],
        )


@dataclass
class ContractInterface:
    schema_version: str
    functions: List[SpecFunction]
    structs: List[SpecStruct]
    unions: List[SpecUnion]
    enums: List[SpecEnum]
    error_enums: List[SpecEnum]
    events: List[SpecEvent]

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ContractInterface":
        return cls(
            schema_version=_required(data, "schema_version"),
            functions=[SpecFunction.from_dict(item) for item in data.get("functions", [])],
            structs=[SpecStruct.from_dict(item) for item in data.get("structs", [])],
            unions=[SpecUnion.from_dict(item) for item in data.get("unions", [])],
            enums=[SpecEnum.from_dict(item) for item in data.get("enums", [])],
            error_enums=[
                SpecEnum.from_dict(item) for item in data.get("error_enums", [])
            ],
            events=[SpecEvent.from_dict(item) for item in data.get("events", [])],
        )


@dataclass
class Finding:
    id: str
    severity: str
    message: str
    path: Optional[str]
    experimental: bool

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Finding":
        return cls(
            id=_required(data, "id"),
            severity=_required(data, "severity"),
            message=_required(data, "message"),
            path=data.get("path"),
            experimental=bool(data.get("experimental", False)),
        )


@dataclass
class AuditReport:
    status: str
    findings: List[Finding]

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AuditReport":
        return cls(
            status=_required(data, "status"),
            findings=[Finding.from_dict(item) for item in data.get("findings", [])],
        )


@dataclass
class InspectResponse:
    wasm: WasmReport
    interface: Optional[ContractInterface]
    audit: Optional[AuditReport]

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "InspectResponse":
        interface = data.get("interface")
        audit = data.get("audit")
        return cls(
            wasm=WasmReport.from_dict(_required(data, "wasm")),
            interface=None
            if interface is None
            else ContractInterface.from_dict(interface),
            audit=None if audit is None else AuditReport.from_dict(audit),
        )


@dataclass
class SpecResponse:
    spec: ContractSpec
    summary: SpecSummary

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SpecResponse":
        return cls(
            spec=ContractSpec.from_dict(_required(data, "spec")),
            summary=SpecSummary.from_dict(_required(data, "summary")),
        )


@dataclass
class FingerprintResponse:
    artifact_sha256: str
    interface_sha256: Optional[str]

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "FingerprintResponse":
        return cls(
            artifact_sha256=_required(data, "artifact_sha256"),
            interface_sha256=data.get("interface_sha256"),
        )


@dataclass
class Change:
    kind: str
    severity: str
    path: str
    detail: str
    old: Optional[str]
    new: Optional[str]

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Change":
        return cls(
            kind=_required(data, "kind"),
            severity=_required(data, "severity"),
            path=_required(data, "path"),
            detail=_required(data, "detail"),
            old=data.get("old"),
            new=data.get("new"),
        )


@dataclass
class DiffSummary:
    total: int
    breaking: int
    non_breaking: int
    informational: int
    by_kind: Dict[str, int] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DiffSummary":
        return cls(
            total=int(_required(data, "total")),
            breaking=int(_required(data, "breaking")),
            non_breaking=int(_required(data, "non_breaking")),
            informational=int(_required(data, "informational")),
            by_kind={
                str(key): int(value) for key, value in data.get("by_kind", {}).items()
            },
        )


@dataclass
class InterfaceDiff:
    changes: List[Change]
    summary: DiffSummary

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "InterfaceDiff":
        return cls(
            changes=[Change.from_dict(item) for item in data.get("changes", [])],
            summary=DiffSummary.from_dict(_required(data, "summary")),
        )


@dataclass
class CompatibilityPolicy:
    rules: Dict[str, str]

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CompatibilityPolicy":
        rules = data.get("rules")
        if not isinstance(rules, dict):
            rules = {}
        return cls(rules={str(key): str(value) for key, value in rules.items()})


@dataclass
class CompatibilityReason:
    breaking: bool
    path: str
    message: str

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CompatibilityReason":
        return cls(
            breaking=bool(_required(data, "breaking")),
            path=_required(data, "path"),
            message=_required(data, "message"),
        )


@dataclass
class CompatibilityAssessment:
    status: str
    policy: CompatibilityPolicy
    reasons: List[CompatibilityReason]
    diff: InterfaceDiff

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CompatibilityAssessment":
        return cls(
            status=_required(data, "status"),
            policy=CompatibilityPolicy.from_dict(_required(data, "policy")),
            reasons=[
                CompatibilityReason.from_dict(item) for item in data.get("reasons", [])
            ],
            diff=InterfaceDiff.from_dict(_required(data, "diff")),
        )


@dataclass
class EventRecord:
    contract_id: Optional[str]
    ledger: Optional[int]
    tx_hash: Optional[str]
    event_type: str
    topics: List[str]
    raw_topics: List[str]
    topic_symbols: List[str]
    data: str
    raw_data: str

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EventRecord":
        return cls(
            contract_id=data.get("contract_id"),
            ledger=_optional_int(data.get("ledger")),
            tx_hash=data.get("tx_hash"),
            event_type=_required(data, "event_type"),
            topics=[str(item) for item in data.get("topics", [])],
            raw_topics=[str(item) for item in data.get("raw_topics", [])],
            topic_symbols=[str(item) for item in data.get("topic_symbols", [])],
            data=str(_required(data, "data")),
            raw_data=str(data.get("raw_data", "")),
        )


@dataclass
class ErrorCatalogEntry:
    code: str
    status: int
    description: str
    retryable: bool

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ErrorCatalogEntry":
        return cls(
            code=_required(data, "code"),
            status=int(_required(data, "status")),
            description=_required(data, "description"),
            retryable=bool(_required(data, "retryable")),
        )


class Page(Generic[T]):
    """One page of a cursor-paginated list response."""

    def __init__(
        self,
        items: List[T],
        count: int,
        has_more: bool,
        next_cursor: Optional[str],
    ) -> None:
        self.items = items
        self.count = count
        self.has_more = has_more
        self.next_cursor = next_cursor

    @classmethod
    def from_dict(
        cls, data: Dict[str, Any], item_parser: Callable[[Dict[str, Any]], T]
    ) -> "Page[T]":
        return cls(
            items=[item_parser(item) for item in data.get("items", [])],
            count=int(_required(data, "count")),
            has_more=bool(_required(data, "has_more")),
            next_cursor=data.get("next_cursor"),
        )

    def __repr__(self) -> str:
        return "Page(items={0!r}, count={1!r}, has_more={2!r}, next_cursor={3!r})".format(
            self.items, self.count, self.has_more, self.next_cursor
        )


@dataclass
class Job:
    id: str
    kind: str
    state: str
    attempts: int
    max_attempts: int
    idempotency_key: Optional[str]
    created_at: int
    started_at: Optional[int]
    finished_at: Optional[int]
    error: Optional[str]
    result: Optional[str]

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Job":
        return cls(
            id=_required(data, "id"),
            kind=_required(data, "kind"),
            state=_required(data, "state"),
            attempts=int(_required(data, "attempts")),
            max_attempts=int(_required(data, "max_attempts")),
            idempotency_key=data.get("idempotency_key"),
            created_at=int(_required(data, "created_at")),
            started_at=_optional_int(data.get("started_at")),
            finished_at=_optional_int(data.get("finished_at")),
            error=data.get("error"),
            result=data.get("result"),
        )


@dataclass
class CreateJobRequest:
    kind: str
    idempotency_key: Optional[str] = None
    max_attempts: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        body: Dict[str, Any] = {"kind": self.kind}
        if self.idempotency_key is not None:
            body["idempotency_key"] = self.idempotency_key
        if self.max_attempts is not None:
            body["max_attempts"] = self.max_attempts
        return body


@dataclass
class JobCancelled:
    id: str
    cancelled: bool

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "JobCancelled":
        return cls(
            id=_required(data, "id"),
            cancelled=bool(_required(data, "cancelled")),
        )


@dataclass
class ApiKeyRecord:
    id: str
    role: str
    scopes: Optional[List[str]]
    label: str
    revoked: bool

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ApiKeyRecord":
        scopes = data.get("scopes")
        return cls(
            id=_required(data, "id"),
            role=_required(data, "role"),
            scopes=None if scopes is None else [str(item) for item in scopes],
            label=_required(data, "label"),
            revoked=bool(_required(data, "revoked")),
        )


@dataclass
class CreateKeyRequest:
    role: str
    label: str
    scopes: Optional[List[str]] = None

    def to_dict(self) -> Dict[str, Any]:
        body: Dict[str, Any] = {"role": self.role, "label": self.label}
        if self.scopes is not None:
            body["scopes"] = list(self.scopes)
        return body


@dataclass
class ApiKeyCreated:
    id: str
    role: str
    scopes: Optional[List[str]]
    label: str
    plaintext: str
    note: str

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ApiKeyCreated":
        scopes = data.get("scopes")
        return cls(
            id=_required(data, "id"),
            role=_required(data, "role"),
            scopes=None if scopes is None else [str(item) for item in scopes],
            label=_required(data, "label"),
            plaintext=_required(data, "plaintext"),
            note=_required(data, "note"),
        )


@dataclass
class ApiKeyRevoked:
    id: str
    revoked: bool

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ApiKeyRevoked":
        return cls(
            id=_required(data, "id"),
            revoked=bool(_required(data, "revoked")),
        )


@dataclass
class WebhookSubscription:
    id: str
    url: str
    events: List[str]
    active: bool

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "WebhookSubscription":
        return cls(
            id=_required(data, "id"),
            url=_required(data, "url"),
            events=[str(item) for item in data.get("events", [])],
            active=bool(_required(data, "active")),
        )


@dataclass
class WebhookCreated:
    id: str
    url: str
    events: List[str]
    active: bool
    secret: str

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "WebhookCreated":
        return cls(
            id=_required(data, "id"),
            url=_required(data, "url"),
            events=[str(item) for item in data.get("events", [])],
            active=bool(_required(data, "active")),
            secret=_required(data, "secret"),
        )


@dataclass
class CreateWebhookRequest:
    url: str
    events: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {"url": self.url, "events": list(self.events)}


@dataclass
class UpdateWebhookRequest:
    url: Optional[str] = None
    events: Optional[List[str]] = None
    active: Optional[bool] = None

    def to_dict(self) -> Dict[str, Any]:
        body: Dict[str, Any] = {}
        if self.url is not None:
            body["url"] = self.url
        if self.events is not None:
            body["events"] = list(self.events)
        if self.active is not None:
            body["active"] = self.active
        return body


@dataclass
class WebhookDeleted:
    id: str
    deleted: bool

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "WebhookDeleted":
        return cls(
            id=_required(data, "id"),
            deleted=bool(_required(data, "deleted")),
        )


@dataclass
class AuditEvent:
    schema_version: str
    timestamp: int
    actor: Optional[str]
    action: str
    resource: str
    outcome: str
    request_id: Optional[str]

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AuditEvent":
        return cls(
            schema_version=_required(data, "schema_version"),
            timestamp=int(_required(data, "timestamp")),
            actor=data.get("actor"),
            action=_required(data, "action"),
            resource=_required(data, "resource"),
            outcome=_required(data, "outcome"),
            request_id=data.get("request_id"),
        )
