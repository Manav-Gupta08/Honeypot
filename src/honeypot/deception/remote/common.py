"""Settings and helpers shared by the remote access honeypots."""

from typing import Self

from pydantic import Field, model_validator

from honeypot.config.models import ResolvedPath, StrictModel
from honeypot.deception.auth import DEFAULT_CREDENTIALS, CredentialRule, accepts_logins
from honeypot.deception.shell import CommandRecord, Shell
from honeypot.deception.system import (
    SystemProfile,
    SystemProfileError,
    VirtualFilesystem,
    load_builtin_system_profile,
    load_system_profile_directory,
)
from honeypot.plugins.base import InteractionLevel
from honeypot.sessions.manager import Session
from honeypot.telemetry.events import EventType

SYSTEM_PROFILE_PATTERN = r"^[a-z0-9][a-z0-9-]{0,63}$"


class SystemSettings(StrictModel):
    """Which simulated machine to present, and how much a session may write to it."""

    system_profile: str = Field(default="ubuntu-server", pattern=SYSTEM_PROFILE_PATTERN)
    system_profile_path: ResolvedPath | None = None
    filesystem_quota_bytes: int = Field(default=8 * 1024 * 1024, ge=0, le=256 * 1024 * 1024)
    """Most bytes one session may write to its copy of the filesystem."""
    max_new_files: int = Field(default=2000, ge=0, le=100_000)
    """Most files and directories one session may create."""

    @model_validator(mode="after")
    def _check_system_profile(self) -> Self:
        if self.system_profile_path is not None and "system_profile" in self.model_fields_set:
            raise ValueError("set either system_profile or system_profile_path, not both")
        # Loading here makes configuration validation report a broken profile.
        try:
            self.load_system_profile()
        except SystemProfileError as exc:
            raise ValueError(str(exc)) from None
        return self

    def load_system_profile(self) -> SystemProfile:
        if self.system_profile_path is not None:
            return load_system_profile_directory(self.system_profile_path)
        return load_builtin_system_profile(self.system_profile)


class LoginSettings(StrictModel):
    """Which logins succeed. Without any allow rule, credentials are only recorded."""

    credentials: tuple[CredentialRule, ...] = Field(default=DEFAULT_CREDENTIALS, max_length=256)
    max_auth_attempts: int = Field(default=3, ge=1, le=20)
    """Failed logins allowed on one connection before it is closed."""
    failure_delay_seconds: float = Field(default=2.0, ge=0, le=10)
    """Pause after a failed login, as a real system makes."""

    @property
    def accepts_logins(self) -> bool:
        return accepts_logins(self.credentials)

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.SYSTEM if self.accepts_logins else InteractionLevel.APPLICATION


def record_login(
    session: Session,
    *,
    method: str,
    username: str,
    password: str | None = None,
    key_fingerprint: str | None = None,
    allowed: bool,
) -> None:
    """Emit ``authentication.attempt`` and, for an accepted login, ``authentication.success``."""
    data: dict[str, object] = {"method": method, "username": username, "password": password}
    if key_fingerprint is not None:
        data["key_fingerprint"] = key_fingerprint
    session.emit(EventType.AUTHENTICATION_ATTEMPT, data)
    if allowed:
        session.emit(EventType.AUTHENTICATION_SUCCESS, {"method": method, "username": username})


def open_shell(
    profile: SystemProfile,
    settings: SystemSettings,
    session: Session,
    username: str,
    *,
    interactive: bool,
    environment: dict[str, str] | None = None,
    filesystem: VirtualFilesystem | None = None,
) -> Shell:
    """Create a shell whose commands are reported as events of ``session``."""

    def report(record: CommandRecord) -> None:
        if session.closed:
            return
        data: dict[str, object] = {
            "command": record.command,
            "working_directory": record.working_directory,
        }
        if record.prompt is not None:
            data["prompt"] = record.prompt
        session.emit(EventType.COMMAND_EXECUTED, data, tags=record.tags)

    return Shell(
        profile,
        username=username,
        interactive=interactive,
        client_address=session.source.ip,
        environment=environment,
        on_command=report,
        max_bytes=settings.filesystem_quota_bytes,
        max_files=settings.max_new_files,
        filesystem=filesystem,
    )


def to_terminal(data: bytes) -> bytes:
    """Convert line feeds to the carriage return and line feed a terminal expects."""
    return data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
