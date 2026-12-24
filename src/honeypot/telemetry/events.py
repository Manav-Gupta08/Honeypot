"""Versioned, normalized event schema.

Every honeypot reports activity as :class:`Event` objects. The envelope fields are
common to all events; ``data`` holds a payload whose shape depends on ``type`` and
is validated against the matching payload model below.

Attacker-controlled strings are truncated rather than rejected so that oversized
input never causes an observation to be lost.
"""

import ipaddress
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any, Final, Literal

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationInfo,
    field_validator,
)

from honeypot.common.text import truncate
from honeypot.common.timeutil import utc_now

SCHEMA_VERSION: Final = "1.5"
SchemaVersion = Literal["1.0", "1.1", "1.2", "1.3", "1.4", "1.5"]
"""Versions this release reads. Versions 1.1 to 1.5 only add optional fields and event
types."""
MAX_HEADERS = 100
MAX_RECIPIENTS = 100
MAX_ATTACHMENTS = 50
MAX_URLS = 50
MAX_SAMPLE_RULES = 50
MAX_SAMPLE_INDICATORS = 50


def _clip(limit: int) -> Callable[[str], str]:
    def clip(value: str) -> str:
        return truncate(value, limit)

    return clip


ShortText = Annotated[str, AfterValidator(_clip(256))]
Text = Annotated[str, AfterValidator(_clip(4096))]
LongText = Annotated[str, AfterValidator(_clip(16384))]
Identifier = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]
Tag = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9:._-]{0,63}$")]
Sha256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Confidence = Literal["low", "medium", "high"]


class EventType(StrEnum):
    CONNECTION_OPENED = "connection.opened"
    CONNECTION_CLOSED = "connection.closed"
    SESSION_STARTED = "session.started"
    SESSION_ENDED = "session.ended"
    AUTHENTICATION_ATTEMPT = "authentication.attempt"
    AUTHENTICATION_SUCCESS = "authentication.success"
    COMMAND_EXECUTED = "command.executed"
    REQUEST_RECEIVED = "request.received"
    FILE_UPLOADED = "file.uploaded"
    FILE_DOWNLOADED = "file.downloaded"
    PROTOCOL_VIOLATION = "protocol.violation"
    EXPLOIT_ATTEMPT = "exploit.attempt"
    SERVICE_ENUMERATED = "service.enumerated"
    CLIENT_IDENTIFIED = "client.identified"
    QUERY_RECEIVED = "query.received"
    DATABASE_QUERY = "database.query"
    EMAIL_RECEIVED = "email.received"
    CANARY_TRIGGERED = "canary.triggered"
    SAMPLE_COLLECTED = "sample.collected"


class Transport(StrEnum):
    TCP = "tcp"
    UDP = "udp"


class Endpoint(BaseModel):
    """A network address and port. IPv4-mapped IPv6 addresses are stored as IPv4."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ip: str
    port: int = Field(ge=0, le=65535)

    @field_validator("ip")
    @classmethod
    def _normalize_ip(cls, value: str) -> str:
        address = ipaddress.ip_address(value)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(address)


class _Payload(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class ConnectionOpenedData(_Payload):
    tls: bool = False


class ConnectionClosedData(_Payload):
    reason: ShortText
    duration_seconds: float = Field(ge=0)
    bytes_received: int = Field(ge=0)
    bytes_sent: int = Field(ge=0)


class SessionStartedData(_Payload):
    interaction_level: int = Field(ge=1, le=4)


class SessionEndedData(_Payload):
    reason: ShortText
    duration_seconds: float = Field(ge=0)
    event_count: int = Field(ge=0)


class AuthenticationAttemptData(_Payload):
    method: ShortText
    username: Text
    password: Text | None = None
    target: Text | None = None
    key_fingerprint: ShortText | None = None
    domain: Text | None = None
    workstation: Text | None = None
    credential_hash: Text | None = None


class AuthenticationSuccessData(_Payload):
    method: ShortText
    username: Text


class CommandExecutedData(_Payload):
    command: LongText
    working_directory: Text | None = None
    prompt: ShortText | None = None


def _cap_headers(headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
    return headers[:MAX_HEADERS]


class RequestReceivedData(_Payload):
    method: ShortText
    target: Text
    path: Text
    query: Text | None = None
    http_version: ShortText | None = None
    host: Text | None = None
    user_agent: Text | None = None
    headers: Annotated[list[tuple[ShortText, Text]], AfterValidator(_cap_headers)] = Field(
        default_factory=list
    )
    body_size: int = Field(default=0, ge=0)
    body_sha256: Sha256 | None = None
    body_preview: LongText | None = None
    body_truncated: bool = False


class FileTransferData(_Payload):
    filename: Text | None = None
    size: int = Field(ge=0)
    sha256: Sha256
    content_type: ShortText | None = None
    truncated: bool = False


class ProtocolViolationData(_Payload):
    reason: ShortText
    detail: Text | None = None
    raw_preview: Text | None = None


class ExploitAttemptData(_Payload):
    category: ShortText
    rule_id: ShortText
    description: Text
    confidence: Confidence
    location: ShortText
    evidence: Text
    related_event_id: uuid.UUID | None = None


class ServiceEnumeratedData(_Payload):
    category: ShortText
    rule_id: ShortText
    description: Text
    resource: Text
    related_event_id: uuid.UUID | None = None


class ClientIdentifiedData(_Payload):
    software: Text
    detail: Text | None = None


class QueryReceivedData(_Payload):
    name: Text
    query_type: ShortText
    query_class: ShortText
    opcode: ShortText
    recursion_desired: bool
    response_code: ShortText
    transaction_id: int = Field(ge=0, le=65535)


class DatabaseQueryData(_Payload):
    statement: LongText
    operation: ShortText
    database: Text | None = None
    error: Text | None = None


def _cap_recipients(recipients: list[str]) -> list[str]:
    return recipients[:MAX_RECIPIENTS]


def _cap_urls(urls: list[str]) -> list[str]:
    return urls[:MAX_URLS]


class EmailAttachmentData(_Payload):
    filename: Text | None = None
    content_type: ShortText
    size: int = Field(ge=0)
    sha256: Sha256


class EmailReceivedData(_Payload):
    helo: Text | None = None
    mail_from: Text | None = None
    recipients: Annotated[list[Text], AfterValidator(_cap_recipients)] = Field(default_factory=list)
    authenticated_as: Text | None = None
    subject: Text | None = None
    message_id: Text | None = None
    size: int = Field(ge=0)
    sha256: Sha256
    headers: Annotated[list[tuple[ShortText, Text]], AfterValidator(_cap_headers)] = Field(
        default_factory=list
    )
    body_preview: LongText | None = None
    truncated: bool = False
    attachments: Annotated[
        list[EmailAttachmentData], AfterValidator(lambda items: items[:MAX_ATTACHMENTS])
    ] = Field(default_factory=list)
    urls: Annotated[list[Text], AfterValidator(_cap_urls)] = Field(default_factory=list)


class CanaryTriggeredData(_Payload):
    canary: ShortText
    kind: ShortText
    field: ShortText
    """The field of the related event that holds the token."""
    issued_by: ShortText | None = None
    issued_to: ShortText | None = None
    related_event_id: uuid.UUID


class SampleIndicatorData(_Payload):
    type: ShortText
    value: Text


class SampleCollectedData(_Payload):
    sha256: Sha256
    """Hash of the collected content, which is all that was received unless truncated."""
    size: int = Field(ge=0)
    filename: Text | None = None
    truncated: bool = False
    first_seen: bool
    """Whether this content was collected for the first time."""
    stored: bool
    """Whether the content is in the quarantine."""
    analysis: Literal["completed", "failed", "skipped"]
    """The fields below are only set by a completed analysis."""
    file_type: ShortText | None = None
    description: Text | None = None
    verdict: Literal["malicious", "suspicious", "unknown"] | None = None
    score: int | None = Field(default=None, ge=0, le=100)
    families: Annotated[list[ShortText], AfterValidator(lambda v: v[:MAX_SAMPLE_RULES])] = Field(
        default_factory=list
    )
    rules: Annotated[list[ShortText], AfterValidator(lambda v: v[:MAX_SAMPLE_RULES])] = Field(
        default_factory=list
    )
    """Names of the YARA rules and findings behind the verdict."""
    indicators: Annotated[
        list[SampleIndicatorData], AfterValidator(lambda v: v[:MAX_SAMPLE_INDICATORS])
    ] = Field(default_factory=list)
    related_event_id: uuid.UUID
    """The event that recorded how the content arrived."""


PAYLOAD_MODELS: Final[dict[EventType, type[BaseModel]]] = {
    EventType.CONNECTION_OPENED: ConnectionOpenedData,
    EventType.CONNECTION_CLOSED: ConnectionClosedData,
    EventType.SESSION_STARTED: SessionStartedData,
    EventType.SESSION_ENDED: SessionEndedData,
    EventType.AUTHENTICATION_ATTEMPT: AuthenticationAttemptData,
    EventType.AUTHENTICATION_SUCCESS: AuthenticationSuccessData,
    EventType.COMMAND_EXECUTED: CommandExecutedData,
    EventType.REQUEST_RECEIVED: RequestReceivedData,
    EventType.FILE_UPLOADED: FileTransferData,
    EventType.FILE_DOWNLOADED: FileTransferData,
    EventType.PROTOCOL_VIOLATION: ProtocolViolationData,
    EventType.EXPLOIT_ATTEMPT: ExploitAttemptData,
    EventType.SERVICE_ENUMERATED: ServiceEnumeratedData,
    EventType.CLIENT_IDENTIFIED: ClientIdentifiedData,
    EventType.QUERY_RECEIVED: QueryReceivedData,
    EventType.DATABASE_QUERY: DatabaseQueryData,
    EventType.EMAIL_RECEIVED: EmailReceivedData,
    EventType.CANARY_TRIGGERED: CanaryTriggeredData,
    EventType.SAMPLE_COLLECTED: SampleCollectedData,
}


class Event(BaseModel):
    """A single normalized observation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: SchemaVersion = SCHEMA_VERSION
    event_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    type: EventType
    timestamp: AwareDatetime = Field(default_factory=utc_now)
    sensor_id: Identifier
    honeypot: Identifier
    instance: Identifier
    session_id: uuid.UUID | None = None
    transport: Transport | None = None
    protocol: Identifier | None = None
    source: Endpoint | None = None
    destination: Endpoint | None = None
    data: dict[str, Any] = Field(default_factory=dict)
    tags: tuple[Tag, ...] = ()

    @field_validator("timestamp")
    @classmethod
    def _to_utc(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)

    @field_validator("data")
    @classmethod
    def _validate_payload(cls, value: dict[str, Any], info: ValidationInfo) -> dict[str, Any]:
        event_type = info.data.get("type")
        if not isinstance(event_type, EventType):
            # The type field itself failed validation and is reported separately.
            return value
        payload = PAYLOAD_MODELS[event_type].model_validate(value)
        return payload.model_dump(mode="json")

    def to_record(self) -> dict[str, Any]:
        """Return the event as a JSON-compatible dictionary."""
        return self.model_dump(mode="json")
