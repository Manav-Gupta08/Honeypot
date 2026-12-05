"""Settings accepted by the MongoDB honeypot."""

import json
from typing import Any

from pydantic import Field, field_validator

from honeypot.deception.database.common import DatabaseSettings
from honeypot.deception.database.mongodb.query import QueryError
from honeypot.deception.database.mongodb.store import check_collection_name, check_database_name

Documents = dict[str, dict[str, list[dict[str, Any]]]]

DEFAULT_DATABASES: Documents = {
    "shop": {
        "customers": [
            {
                "name": "Laura Bennett",
                "email": "laura.bennett@example.com",
                "phone": "+1-202-555-0143",
                "city": "Portland",
                "orders": 7,
            },
            {
                "name": "Omar Haddad",
                "email": "omar.haddad@example.com",
                "phone": "+1-202-555-0178",
                "city": "Denver",
                "orders": 2,
            },
            {
                "name": "Mei Tanaka",
                "email": "mei.tanaka@example.com",
                "phone": "+1-202-555-0110",
                "city": "Austin",
                "orders": 12,
            },
        ],
        "orders": [
            {
                "number": 10231,
                "customer": "laura.bennett@example.com",
                "total": 84.5,
                "status": "shipped",
            },
            {
                "number": 10232,
                "customer": "mei.tanaka@example.com",
                "total": 19.99,
                "status": "paid",
            },
            {
                "number": 10233,
                "customer": "omar.haddad@example.com",
                "total": 240.0,
                "status": "pending",
            },
        ],
        "users": [
            {
                "username": "admin",
                "password": "$2b$12$Q3m0qJ8yGd1vYbq1x0e9AeZ0yq5kq4mFQ2v1kq0tP6WmVYb8i3n5e",
                "role": "administrator",
            },
            {
                "username": "support",
                "password": "$2b$12$4xvHf2l2mJw7w1eS0sYk0O7f8x1q3n2mWb6PzQ3u1sVt9cR0aL2yK",
                "role": "support",
            },
        ],
    }
}


class MongoDBSettings(DatabaseSettings):
    version: str = Field(default="6.0.13", pattern=r"^[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,3}$")
    """Version reported by ``buildInfo`` and ``serverStatus``."""
    git_version: str = Field(
        default="3b13907f9bdf6bd3264d67140d6c215d51bbd20c", pattern=r"^[0-9a-f]{40}$"
    )
    """Source revision reported by ``buildInfo``."""
    hostname: str = Field(default="db01", min_length=1, max_length=64)
    """Host name reported by ``hostInfo`` and ``serverStatus``."""
    os_name: str = Field(default="Ubuntu", min_length=1, max_length=64)
    os_version: str = Field(default="20.04", min_length=1, max_length=32)
    uptime_days: float = Field(default=41.0, ge=0, le=3650)
    """How long the server appears to have been running when the honeypot starts."""
    require_auth: bool = False
    """Refuse commands until a client logs in, as a server with access control does.

    Without it the server is open, as the servers that ransom bots look for are.
    """
    databases: Documents = Field(default_factory=lambda: json.loads(json.dumps(DEFAULT_DATABASES)))
    """Decoy documents by database and collection. Each source address starts with these."""
    max_message_bytes: int = Field(default=4 * 1024 * 1024, ge=1024, le=48_000_000)
    """Largest message accepted. Larger ones close the connection."""

    @field_validator("databases")
    @classmethod
    def _check_databases(cls, value: Documents) -> Documents:
        if len(json.dumps(value, default=str)) > 1024 * 1024:
            raise ValueError("databases may hold at most 1 MiB in total")
        for database, collections in value.items():
            if database in ("admin", "config", "local"):
                raise ValueError(f"database {database!r} is part of every server")
            try:
                check_database_name(database)
                for collection in collections:
                    check_collection_name(database, collection)
            except QueryError as exc:
                raise ValueError(exc.message) from exc
        return value
