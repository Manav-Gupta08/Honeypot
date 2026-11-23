"""Settings accepted by the HTTP honeypot."""

from typing import Self

from pydantic import Field, model_validator

from honeypot.config.models import ResolvedPath, StrictModel
from honeypot.deception.web.http.profiles import (
    Profile,
    ProfileError,
    load_builtin_profile,
    load_profile_directory,
)

PROFILE_NAME_PATTERN = r"^[a-z0-9][a-z0-9-]{0,63}$"


class HTTPSettings(StrictModel):
    profile: str = Field(default="nginx-default", pattern=PROFILE_NAME_PATTERN)
    profile_path: ResolvedPath | None = None
    variables: dict[str, str] = Field(default_factory=dict)
    max_header_bytes: int = Field(default=16_384, ge=1024, le=262_144)
    max_body_bytes: int = Field(default=131_072, ge=0, le=16 * 1024 * 1024)
    body_preview_bytes: int = Field(default=2048, ge=0, le=16_384)
    max_requests_per_connection: int = Field(default=100, ge=1, le=10_000)
    keep_alive: bool = True

    @model_validator(mode="after")
    def _check_profile(self) -> Self:
        if self.profile_path is not None and "profile" in self.model_fields_set:
            raise ValueError("set either profile or profile_path, not both")
        # Loading the profile here makes configuration validation catch a missing or
        # broken profile instead of leaving it to fail when the honeypot starts.
        try:
            self.load_profile()
        except ProfileError as exc:
            raise ValueError(str(exc)) from None
        return self

    def load_profile(self) -> Profile:
        """Load and render the configured profile."""
        if self.profile_path is not None:
            return load_profile_directory(self.profile_path, self.variables)
        return load_builtin_profile(self.profile, self.variables)
