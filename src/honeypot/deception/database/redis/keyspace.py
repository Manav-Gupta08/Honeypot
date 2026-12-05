"""The data of a Redis honeypot: 16 databases of strings, lists, hashes and sets."""

import copy
import time
from collections.abc import Callable
from dataclasses import dataclass

from honeypot.deception.database.common import Quota

DATABASES = 16
ENTRY_OVERHEAD = 16

Value = bytes | list[bytes] | dict[bytes, bytes] | set[bytes]


@dataclass
class Entry:
    value: Value
    expires_at: float | None = None
    """Monotonic time after which the key no longer exists."""

    @property
    def type_name(self) -> str:
        if isinstance(self.value, bytes):
            return "string"
        if isinstance(self.value, list):
            return "list"
        if isinstance(self.value, dict):
            return "hash"
        return "set"


def entry_size(key: bytes, entry: Entry) -> int:
    """Approximate memory an entry takes, for the storage quota."""
    value = entry.value
    if isinstance(value, bytes):
        size = len(value)
    elif isinstance(value, dict):
        size = sum(len(field) + len(item) + ENTRY_OVERHEAD for field, item in value.items())
    else:
        size = sum(len(item) + ENTRY_OVERHEAD for item in value)
    return len(key) + size + ENTRY_OVERHEAD


class Keyspace:
    """Databases of one source address, with lazy expiry and a storage quota."""

    def __init__(self, quota: Quota, clock: Callable[[], float] = time.monotonic) -> None:
        self.databases: list[dict[bytes, Entry]] = [{} for _ in range(DATABASES)]
        self.quota = quota
        self._clock = clock

    def clone(self, quota: Quota) -> "Keyspace":
        other = Keyspace(quota, self._clock)
        other.databases = copy.deepcopy(self.databases)
        return other

    def now(self) -> float:
        return self._clock()

    def lookup(self, db: int, key: bytes) -> Entry | None:
        database = self.databases[db]
        entry = database.get(key)
        if entry is None:
            return None
        if entry.expires_at is not None and entry.expires_at <= self._clock():
            self.delete(db, key)
            return None
        return entry

    def keys(self, db: int) -> list[bytes]:
        """Keys that have not expired, in insertion order."""
        return [key for key in list(self.databases[db]) if self.lookup(db, key) is not None]

    def store(self, db: int, key: bytes, entry: Entry) -> bool:
        """Set ``key`` to ``entry``; ``False`` if the quota does not allow it."""
        database = self.databases[db]
        old = database.get(key)
        delta = entry_size(key, entry) - (entry_size(key, old) if old is not None else 0)
        if delta > 0 and not self.quota.charge(delta):
            return False
        if delta < 0:
            self.quota.release(-delta)
        database[key] = entry
        return True

    def resize(self, db: int, key: bytes, before: int) -> None:
        """Account for an in-place change of an entry that was ``before`` bytes."""
        entry = self.databases[db].get(key)
        after = entry_size(key, entry) if entry is not None else 0
        if after > before:
            self.quota.used += after - before
        else:
            self.quota.release(before - after)

    def delete(self, db: int, key: bytes) -> bool:
        entry = self.databases[db].pop(key, None)
        if entry is None:
            return False
        self.quota.release(entry_size(key, entry))
        return True

    def flush(self, db: int | None = None) -> None:
        for index in range(DATABASES) if db is None else (db,):
            for key in list(self.databases[index]):
                self.delete(index, key)
