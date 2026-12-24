"""Files of attackers on disk, in a form that cannot do harm there.

A sample is stored under its SHA-256, never under a name an attacker chose. Its bytes are
encoded with a fixed key, so that nothing can run it by accident and virus scanners of the
host leave it alone. The encoding is no secret: ``honeypot samples export`` undoes it.
"""

import contextlib
import hashlib
import os
import re
import shutil
import tempfile
from pathlib import Path

from honeypot.common.errors import StorageError

MAGIC = b"HONEYPOT-QUARANTINE-1\n"
SUFFIX = ".quarantined"
_KEY = 0xA5
_ENCODE = bytes(value ^ _KEY for value in range(256))
_SHA256 = re.compile(r"[0-9a-f]{64}")


class Quarantine:
    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self._files = directory / "files"

    def create(self) -> None:
        """Make the directories, readable only by the account of the honeypot."""
        try:
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            self._files.mkdir(mode=0o700, exist_ok=True)
        except OSError as exc:
            raise StorageError(f"cannot create quarantine {self.directory}: {exc}") from exc
        if not os.access(self._files, os.W_OK | os.X_OK):
            raise StorageError(f"quarantine {self._files} is not writable")

    def path(self, sha256: str) -> Path:
        if not _SHA256.fullmatch(sha256):
            raise ValueError("a sample is named by its SHA-256")
        return self._files / sha256[:2] / f"{sha256}{SUFFIX}"

    def free_bytes(self) -> int:
        return shutil.disk_usage(self.directory).free

    def store(self, sha256: str, data: bytes) -> None:
        """Write a sample, either completely or not at all."""
        path = self.path(sha256)
        temporary: str | None = None
        try:
            path.parent.mkdir(mode=0o700, exist_ok=True)
            descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=".new-")
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(MAGIC)
                handle.write(data.translate(_ENCODE))
            os.chmod(temporary, 0o600)
            os.replace(temporary, path)
        except OSError as exc:
            if temporary is not None:
                with contextlib.suppress(OSError):
                    os.unlink(temporary)
            raise StorageError(f"cannot store sample {sha256}: {exc}") from exc

    def read(self, sha256: str) -> bytes:
        """The original bytes of a sample."""
        path = self.path(sha256)
        try:
            raw = path.read_bytes()
        except FileNotFoundError:
            raise StorageError(f"the content of sample {sha256} is not in the quarantine") from None
        except OSError as exc:
            raise StorageError(f"cannot read sample {sha256}: {exc}") from exc
        data = raw[len(MAGIC) :].translate(_ENCODE)
        if not raw.startswith(MAGIC) or hashlib.sha256(data).hexdigest() != sha256:
            raise StorageError(f"sample {sha256} is damaged")
        return data

    def remove(self, sha256: str) -> None:
        try:
            self.path(sha256).unlink(missing_ok=True)
        except OSError as exc:
            raise StorageError(f"cannot delete sample {sha256}: {exc}") from exc
