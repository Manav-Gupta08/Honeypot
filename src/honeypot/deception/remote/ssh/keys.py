"""SSH host keys: generated in memory or kept in a directory between restarts."""

import contextlib
import os
from pathlib import Path

from honeypot.common.errors import PluginError
from honeypot.deception.remote.ssh._compat import asyncssh
from honeypot.deception.remote.ssh.settings import HostKeyType

_ALGORITHMS: dict[HostKeyType, str] = {
    "rsa": "ssh-rsa",
    "ecdsa": "ecdsa-sha2-nistp256",
    "ed25519": "ssh-ed25519",
}
RSA_KEY_BITS = 3072


def _generate(kind: HostKeyType) -> asyncssh.SSHKey:
    if kind == "rsa":
        return asyncssh.generate_private_key(_ALGORITHMS[kind], key_size=RSA_KEY_BITS)
    return asyncssh.generate_private_key(_ALGORITHMS[kind])


def load_host_keys(types: tuple[HostKeyType, ...], directory: Path | None) -> list[asyncssh.SSHKey]:
    """Return one host key per type, in the order OpenSSH offers them."""
    order = [kind for kind in ("rsa", "ecdsa", "ed25519") if kind in types]
    return [_host_key(kind, directory) for kind in order]


def _host_key(kind: HostKeyType, directory: Path | None) -> asyncssh.SSHKey:
    if directory is None:
        return _generate(kind)
    path = directory / f"ssh_host_{kind}_key"
    if path.exists():
        try:
            return asyncssh.read_private_key(path)
        except (OSError, ValueError, asyncssh.KeyImportError) as exc:
            raise PluginError(f"cannot read SSH host key {path}: {exc}") from exc
    key = _generate(kind)
    try:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as exc:
        raise PluginError(f"cannot create SSH host key {path}: {exc}") from exc
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(key.export_private_key())
    except OSError as exc:
        # Remove the partial file this call created so the next start can retry.
        with contextlib.suppress(OSError):
            path.unlink()
        raise PluginError(f"cannot write SSH host key {path}: {exc}") from exc
    return key
