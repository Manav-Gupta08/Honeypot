"""Settings accepted by the Redis honeypot."""

from pydantic import Field, field_validator

from honeypot.deception.database.common import DatabaseSettings

DEFAULT_KEYS: dict[str, str] = {
    "session:7f3c9a2e41b8d05c": '{"user_id":17,"username":"admin","role":"administrator"}',
    "session:c41d8e9a03f27b6e": '{"user_id":42,"username":"jsmith","role":"editor"}',
    "config:smtp_host": "mail.internal.example.com",
    "queue:mail:pending": "3",
}


class RedisSettings(DatabaseSettings):
    version: str = Field(default="5.0.7", pattern=r"^[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,3}$")
    """Version reported by ``INFO``."""
    os: str = Field(default="Linux 5.4.0-169-generic x86_64", min_length=1, max_length=128)
    """Operating system reported by ``INFO``."""
    uptime_days: float = Field(default=23.0, ge=0, le=3650)
    """How long the server appears to have been running when the honeypot starts."""
    keys: dict[str, str] = Field(default_factory=lambda: dict(DEFAULT_KEYS), max_length=1000)
    """String keys in database 0. Each source address starts with these."""
    max_arguments: int = Field(default=1024, ge=1, le=1_048_576)
    """Most arguments in one command. Longer commands are a protocol error."""
    max_bulk_bytes: int = Field(default=524_288, ge=1, le=64 * 1024 * 1024)
    """Largest argument accepted. Larger ones are a protocol error."""

    @field_validator("keys")
    @classmethod
    def _check_keys(cls, value: dict[str, str]) -> dict[str, str]:
        if sum(len(key) + len(item) for key, item in value.items()) > 1024 * 1024:
            raise ValueError("keys may hold at most 1 MiB in total")
        return value
