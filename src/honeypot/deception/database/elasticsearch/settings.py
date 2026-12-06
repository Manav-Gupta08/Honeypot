"""Settings accepted by the Elasticsearch honeypot."""

import json
from ipaddress import IPv4Address
from typing import Any

from pydantic import Field, field_validator

from honeypot.deception.database.common import DatabaseSettings
from honeypot.deception.database.elasticsearch.indices import ESError, check_index_name

Indices = dict[str, list[dict[str, Any]]]

DEFAULT_INDICES: Indices = {
    "customers": [
        {
            "first_name": "Laura",
            "last_name": "Bennett",
            "email": "laura.bennett@example.com",
            "phone": "+1-202-555-0143",
            "city": "Portland",
            "plan": "business",
        },
        {
            "first_name": "Omar",
            "last_name": "Haddad",
            "email": "omar.haddad@example.com",
            "phone": "+1-202-555-0178",
            "city": "Denver",
            "plan": "free",
        },
        {
            "first_name": "Mei",
            "last_name": "Tanaka",
            "email": "mei.tanaka@example.com",
            "phone": "+1-202-555-0110",
            "city": "Austin",
            "plan": "business",
        },
    ],
    "app-logs": [
        {"level": "INFO", "service": "checkout", "message": "payment authorised", "status": 200},
        {"level": "WARN", "service": "auth", "message": "too many login attempts", "status": 429},
        {"level": "ERROR", "service": "search", "message": "upstream timeout", "status": 504},
    ],
}


class ElasticsearchSettings(DatabaseSettings):
    version: str = Field(default="7.17.15", pattern=r"^7\.[0-9]{1,2}\.[0-9]{1,3}$")
    """Version reported by the root endpoint and the node APIs."""
    build_hash: str = Field(
        default="0b8ecfb4378335f4689c4223d1f1115f16bef3ba", pattern=r"^[0-9a-f]{40}$"
    )
    build_age_days: float = Field(default=420.0, ge=0, le=3650)
    """How long before the honeypot starts the reported build was made."""
    cluster_name: str = Field(default="elasticsearch", min_length=1, max_length=64)
    node_name: str = Field(default="es01", min_length=1, max_length=64)
    lucene_version: str = Field(default="8.11.1", pattern=r"^[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,3}$")
    publish_address: IPv4Address = IPv4Address("10.0.2.15")
    """Address the node reports as its own in the node and cat APIs."""
    uptime_days: float = Field(default=37.0, ge=0, le=3650)
    """How long the node appears to have been running when the honeypot starts."""
    indices: Indices = Field(default_factory=lambda: json.loads(json.dumps(DEFAULT_INDICES)))
    """Decoy documents by index. Each source address starts with these."""
    max_header_bytes: int = Field(default=16_384, ge=1024, le=262_144)
    max_body_bytes: int = Field(default=1_048_576, ge=0, le=16 * 1024 * 1024)
    """Largest request body read. A larger request is answered with an error."""
    body_preview_bytes: int = Field(default=2048, ge=0, le=16_384)
    max_requests_per_connection: int = Field(default=100, ge=1, le=10_000)
    keep_alive: bool = True

    @field_validator("indices")
    @classmethod
    def _check_indices(cls, value: Indices) -> Indices:
        if len(json.dumps(value)) > 1024 * 1024:
            raise ValueError("indices may hold at most 1 MiB in total")
        for name in value:
            try:
                check_index_name(name)
            except ESError as exc:
                raise ValueError(exc.reason) from exc
        return value
