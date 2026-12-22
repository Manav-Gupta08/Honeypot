"""Buckets and objects of the S3 honeypot, one copy for each source address."""

import hashlib
import time
from dataclasses import dataclass, field

from honeypot.deception.database.common import Quota

MAX_BUCKETS = 100
MAX_NEW_OBJECTS = 1000
OBJECT_OVERHEAD = 256
"""Bytes charged for an object besides its key and content."""


@dataclass(frozen=True)
class StoredObject:
    data: bytes
    modified: float
    content_type: str = "binary/octet-stream"
    metadata: tuple[tuple[str, str], ...] = ()

    @property
    def etag(self) -> str:
        return hashlib.md5(self.data, usedforsecurity=False).hexdigest()


@dataclass
class Bucket:
    created: float
    public: bool = False
    objects: dict[str, StoredObject] = field(default_factory=dict)
    configuration: dict[str, bytes] = field(default_factory=dict)
    """Subresources that were set, such as ``policy``, as they arrived."""


class Store:
    """What one source address sees."""

    def __init__(self, quota: int) -> None:
        self.buckets: dict[str, Bucket] = {}
        self.quota = Quota(quota)
        self.added = 0
        self.filled = False
        """Whether the decoy data has been put in place."""
        self.login: tuple[object, str] | None = None
        """The session and key of the last accepted signature."""

    def put(self, bucket: Bucket, key: str, stored: StoredObject) -> bool:
        """Store an object. Returns whether there is room for it."""
        self.discard(bucket, key)
        if self.added >= MAX_NEW_OBJECTS or not self.quota.charge(self._size(key, stored)):
            return False
        self.added += 1
        bucket.objects[key] = stored
        return True

    def discard(self, bucket: Bucket, key: str) -> bool:
        stored = bucket.objects.pop(key, None)
        if stored is None:
            return False
        self.quota.release(self._size(key, stored))
        return True

    def configure(self, bucket: Bucket, name: str, data: bytes) -> bool:
        previous = bucket.configuration.pop(name, b"")
        self.quota.release(len(previous))
        if not self.quota.charge(len(data)):
            return False
        bucket.configuration[name] = data
        return True

    def create(self, name: str) -> bool:
        if len(self.buckets) >= MAX_BUCKETS:
            return False
        self.buckets[name] = Bucket(created=time.time())
        return True

    @staticmethod
    def _size(key: str, stored: StoredObject) -> int:
        extra = sum(len(name) + len(value) for name, value in stored.metadata)
        return OBJECT_OVERHEAD + len(key) + len(stored.data) + extra
