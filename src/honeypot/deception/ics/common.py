"""What the industrial honeypots share: their settings and the events they report."""

from collections.abc import Iterable
from typing import ClassVar, Self

from pydantic import Field, model_validator

from honeypot.config.models import ResolvedPath, StrictModel
from honeypot.deception.ics.profile import (
    DeviceProfile,
    Point,
    ProfileError,
    load_builtin_device_profile,
    load_device_profile_file,
)
from honeypot.deception.iot.common import EVIDENCE_LIMIT, RAW_PREVIEW_BYTES, Enumeration, Finding
from honeypot.sessions.manager import Session
from honeypot.telemetry.events import EventType

PROFILE_PATTERN = r"^[a-z0-9][a-z0-9-]{0,63}$"


class DeviceSettings(StrictModel):
    """Which device to imitate, and how much to remember of what is done to it."""

    protocol_section: ClassVar[str] = ""
    """The section a profile needs for this protocol."""

    device_profile: str = Field(default="", pattern=PROFILE_PATTERN)
    device_profile_path: ResolvedPath | None = None
    max_tracked_sources: int = Field(default=128, ge=1, le=10_000)
    """Source addresses whose changes are remembered."""

    @model_validator(mode="after")
    def _check_profile(self) -> Self:
        if self.device_profile_path is not None and "device_profile" in self.model_fields_set:
            raise ValueError("set either device_profile or device_profile_path, not both")
        # Loading here makes configuration validation report a broken profile.
        try:
            self.load_device_profile()
        except ProfileError as exc:
            raise ValueError(str(exc)) from None
        return self

    def load_device_profile(self) -> DeviceProfile:
        if self.device_profile_path is not None:
            profile = load_device_profile_file(self.device_profile_path)
        else:
            profile = load_builtin_device_profile(self.device_profile)
        if getattr(profile, self.protocol_section) is None:
            raise ProfileError(
                f"device profile {profile.name!r} has no {self.protocol_section} section"
            )
        return profile


def describe_points(points: Iterable[Point]) -> str:
    """The points a request changes, for the evidence of a finding."""
    return ", ".join(
        f"{point.name} ({point.description})" if point.description else point.name
        for point in points
    )


def record_command(session: Session, command: str, *, tags: Iterable[str] = ()) -> None:
    session.emit(
        EventType.COMMAND_EXECUTED,
        {"command": command[:EVIDENCE_LIMIT], "working_directory": None},
        tags=tags,
    )


def record_finding(session: Session, finding: Finding, location: str) -> None:
    session.emit(
        EventType.EXPLOIT_ATTEMPT,
        {
            "category": finding.category,
            "rule_id": finding.rule_id,
            "description": finding.description,
            "confidence": finding.confidence,
            "location": location,
            "evidence": finding.evidence[:EVIDENCE_LIMIT],
        },
    )


class EnumerationLog:
    """Reports each kind of reconnaissance once in a session."""

    def __init__(self) -> None:
        self._seen: set[str] = set()

    def record(self, session: Session, enumeration: Enumeration, resource: str) -> None:
        if enumeration.rule_id in self._seen:
            return
        self._seen.add(enumeration.rule_id)
        session.emit(
            EventType.SERVICE_ENUMERATED,
            {
                "category": enumeration.category,
                "rule_id": enumeration.rule_id,
                "description": enumeration.description,
                "resource": resource,
            },
        )


def record_violation(session: Session, reason: str, detail: str, data: bytes) -> None:
    session.emit(
        EventType.PROTOCOL_VIOLATION,
        {
            "reason": reason,
            "detail": detail,
            "raw_preview": data[:RAW_PREVIEW_BYTES].hex() or None,
        },
    )
