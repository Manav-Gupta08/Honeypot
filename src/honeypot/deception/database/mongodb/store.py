"""The databases, collections and documents that one source address sees."""

import copy
import uuid
from dataclasses import dataclass, field
from typing import Any

from honeypot.deception.database.common import Quota
from honeypot.deception.database.mongodb.bson import encode, is_number, new_object_id
from honeypot.deception.database.mongodb.query import QueryError, shell

COLLECTION_OVERHEAD = 512
"""Bytes charged to the quota for each collection, so that empty ones are not free."""
MAX_NAME_BYTES = 120

ID_INDEX: dict[str, Any] = {"v": 2, "key": {"_id": 1}, "name": "_id_"}


def document_size(document: dict[str, Any]) -> int:
    return len(encode(document))


def id_key(value: Any) -> tuple[str, Any]:
    """A key under which equal ``_id`` values collide, as they do in the server's index."""
    if is_number(value):
        return ("number", float(value))
    return ("bson", encode({"": value}))


def disk_full() -> QueryError:
    return QueryError(
        14031, "OutOfDiskSpace", "Command cannot be executed because the disk is nearly full"
    )


def check_database_name(name: str) -> None:
    if not name or len(name.encode()) >= 64 or any(char in name for char in '/\\. "$\x00'):
        raise QueryError(73, "InvalidNamespace", f"Invalid database name: '{name}'")


def check_collection_name(database: str, name: Any) -> str:
    if not isinstance(name, str):
        raise QueryError(
            73,
            "InvalidNamespace",
            f"collection name has invalid type {type(name).__name__}",
        )
    if not name or "$" in name or "\x00" in name or name.startswith("."):
        raise QueryError(73, "InvalidNamespace", f"Invalid namespace specified '{database}.{name}'")
    if len(f"{database}.{name}".encode()) > MAX_NAME_BYTES * 2:
        raise QueryError(73, "InvalidNamespace", f"Fully qualified namespace is too long: {name}")
    return name


@dataclass
class Collection:
    documents: list[dict[str, Any]] = field(default_factory=list)
    indexes: list[dict[str, Any]] = field(default_factory=lambda: [copy.deepcopy(ID_INDEX)])
    uuid: bytes = field(default_factory=lambda: uuid.uuid4().bytes)
    options: dict[str, Any] = field(default_factory=dict)
    size: int = 0
    ids: set[tuple[str, Any]] = field(default_factory=set)

    def copy(self) -> "Collection":
        return Collection(
            documents=copy.deepcopy(self.documents),
            indexes=copy.deepcopy(self.indexes),
            uuid=self.uuid,
            options=copy.deepcopy(self.options),
            size=self.size,
            ids=set(self.ids),
        )


class Store:
    """Databases of collections of documents, within a storage quota."""

    def __init__(self, quota: Quota) -> None:
        self.quota = quota
        self.databases: dict[str, dict[str, Collection]] = {}

    def clone(self, quota: Quota) -> "Store":
        store = Store(quota)
        store.databases = {
            name: {collection: data.copy() for collection, data in collections.items()}
            for name, collections in self.databases.items()
        }
        return store

    def collection(self, database: str, name: str) -> Collection | None:
        return self.databases.get(database, {}).get(name)

    def create(self, database: str, name: str, options: dict[str, Any] | None = None) -> Collection:
        """Create a collection, which must not exist yet."""
        check_database_name(database)
        if not self.quota.charge(COLLECTION_OVERHEAD):
            raise disk_full()
        collection = Collection(options=dict(options or {}))
        self.databases.setdefault(database, {})[name] = collection
        return collection

    def ensure(self, database: str, name: str) -> tuple[Collection, bool]:
        """Return a collection, creating it if needed, and whether it was created."""
        existing = self.collection(database, name)
        if existing is not None:
            return existing, False
        return self.create(database, name), True

    def insert(self, database: str, name: str, document: dict[str, Any]) -> dict[str, Any]:
        """Insert a document, giving it an ``_id`` if it has none; return what was stored."""
        if "_id" not in document:
            document = {"_id": new_object_id(), **document}
        collection, _ = self.ensure(database, name)
        key = id_key(document["_id"])
        if key in collection.ids:
            raise QueryError(
                11000,
                "DuplicateKey",
                f"E11000 duplicate key error collection: {database}.{name} index: _id_ "
                f"dup key: {{ _id: {shell(document['_id'])} }}",
            )
        size = document_size(document)
        if not self.quota.charge(size):
            raise disk_full()
        stored = copy.deepcopy(document)
        collection.documents.append(stored)
        collection.ids.add(key)
        collection.size += size
        return stored

    def replace(self, collection: Collection, index: int, document: dict[str, Any]) -> None:
        old = collection.documents[index]
        old_size, new_size = document_size(old), document_size(document)
        if new_size > old_size and not self.quota.charge(new_size - old_size):
            raise disk_full()
        self.quota.release(old_size - new_size)
        collection.documents[index] = document
        collection.size += new_size - old_size

    def remove(self, collection: Collection, indexes: list[int]) -> None:
        for index in sorted(indexes, reverse=True):
            document = collection.documents.pop(index)
            size = document_size(document)
            collection.ids.discard(id_key(document.get("_id")))
            collection.size -= size
            self.quota.release(size)

    def drop(self, database: str, name: str) -> Collection | None:
        collections = self.databases.get(database)
        if collections is None or name not in collections:
            return None
        dropped = collections.pop(name)
        self.quota.release(dropped.size + COLLECTION_OVERHEAD)
        if not collections:
            del self.databases[database]
        return dropped

    def drop_database(self, database: str) -> bool:
        collections = self.databases.pop(database, None)
        if collections is None:
            return False
        for collection in collections.values():
            self.quota.release(collection.size + COLLECTION_OVERHEAD)
        return True

    def database_size(self, database: str) -> int:
        return sum(
            collection.size + 4096 * len(collection.indexes)
            for collection in self.databases.get(database, {}).values()
        )
