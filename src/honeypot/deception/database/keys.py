"""Certificates and keys that honeypots make for themselves.

They are generated in memory, or kept in a directory so that returning clients see
the same certificate. Generated certificates imitate the ones the imitated server
creates for itself, such as MySQL's auto-generated CA and server certificates.
"""

import contextlib
import datetime
import ipaddress
import os
import ssl
import tempfile
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from honeypot.common.errors import PluginError

RSA_KEY_BITS = 2048
CERTIFICATE_DAYS = 3650


@dataclass(frozen=True)
class CertificateSpec:
    """What a generated certificate looks like."""

    file_prefix: str
    """Files are ``<prefix>-key.pem`` and ``<prefix>-cert.pem``."""
    common_name: str
    issuer_common_name: str | None = None
    """Issue the certificate from a CA with this name, instead of self-signing it."""
    host_names: tuple[str, ...] = ()
    """Names and addresses that the certificate is valid for."""


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _private_pem(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )


def _certificate(
    subject: str,
    key: rsa.RSAPrivateKey,
    issuer: str,
    issuer_key: rsa.RSAPrivateKey,
    *,
    ca: bool,
    host_names: tuple[str, ...] = (),
) -> x509.Certificate:
    now = datetime.datetime.now(datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(_name(issuer))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=CERTIFICATE_DAYS))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if host_names:
        names = [_general_name(name) for name in host_names]
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def _general_name(name: str) -> x509.GeneralName:
    try:
        return x509.IPAddress(ipaddress.ip_address(name))
    except ValueError:
        return x509.DNSName(name)


def generate_certificate(spec: CertificateSpec) -> tuple[bytes, bytes]:
    """Return a new private key and certificate chain, both PEM encoded."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_BITS)
    if spec.issuer_common_name is None:
        certificate = _certificate(
            spec.common_name, key, spec.common_name, key, ca=False, host_names=spec.host_names
        )
        chain = certificate.public_bytes(serialization.Encoding.PEM)
    else:
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_BITS)
        ca = _certificate(spec.issuer_common_name, ca_key, spec.issuer_common_name, ca_key, ca=True)
        certificate = _certificate(
            spec.common_name,
            key,
            spec.issuer_common_name,
            ca_key,
            ca=False,
            host_names=spec.host_names,
        )
        chain = certificate.public_bytes(serialization.Encoding.PEM) + ca.public_bytes(
            serialization.Encoding.PEM
        )
    return _private_pem(key), chain


def _write_private(path: Path, data: bytes) -> None:
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as exc:
        raise PluginError(f"cannot create {path}: {exc}") from exc
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
    except OSError as exc:
        with contextlib.suppress(OSError):
            path.unlink()
        raise PluginError(f"cannot write {path}: {exc}") from exc


def _directory(directory: Path) -> None:
    try:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError as exc:
        raise PluginError(f"cannot create key directory {directory}: {exc}") from exc


def _context(key_pem: bytes, chain_pem: bytes) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    # load_cert_chain reads files only; the files live just long enough to be loaded.
    with tempfile.TemporaryDirectory() as scratch:
        key_path = Path(scratch) / "key.pem"
        chain_path = Path(scratch) / "chain.pem"
        _write_private(key_path, key_pem)
        _write_private(chain_path, chain_pem)
        context.load_cert_chain(chain_path, key_path)
    return context


def server_certificate(
    spec: CertificateSpec, directory: Path | None
) -> tuple[ssl.SSLContext, bytes]:
    """A TLS server context and its certificate chain, kept in ``directory`` or new."""
    if directory is None:
        key_pem, chain_pem = generate_certificate(spec)
        return _context(key_pem, chain_pem), chain_pem
    key_path = directory / f"{spec.file_prefix}-key.pem"
    chain_path = directory / f"{spec.file_prefix}-cert.pem"
    if key_path.exists() or chain_path.exists():
        try:
            key_pem = key_path.read_bytes()
            chain_pem = chain_path.read_bytes()
            return _context(key_pem, chain_pem), chain_pem
        except (OSError, ssl.SSLError) as exc:
            raise PluginError(f"cannot load the certificate in {directory}: {exc}") from exc
    key_pem, chain_pem = generate_certificate(spec)
    _directory(directory)
    _write_private(key_path, key_pem)
    _write_private(chain_path, chain_pem)
    return _context(key_pem, chain_pem), chain_pem


def server_tls_context(spec: CertificateSpec, directory: Path | None) -> ssl.SSLContext:
    """A TLS server context with the certificate kept in ``directory``, or a new one."""
    return server_certificate(spec, directory)[0]


def rsa_key(name: str, directory: Path | None) -> rsa.RSAPrivateKey:
    """An RSA key kept in ``directory`` as ``<name>.pem``, or a new one."""
    if directory is not None:
        path = directory / f"{name}.pem"
        if path.exists():
            try:
                key = serialization.load_pem_private_key(path.read_bytes(), password=None)
            except (OSError, ValueError, TypeError) as exc:
                raise PluginError(f"cannot read key {path}: {exc}") from exc
            if not isinstance(key, rsa.RSAPrivateKey):
                raise PluginError(f"{path} is not an RSA private key")
            return key
    key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_BITS)
    if directory is not None:
        _directory(directory)
        _write_private(directory / f"{name}.pem", _private_pem(key))
    return key


def public_pem(key: rsa.RSAPrivateKey) -> bytes:
    """The public half of ``key`` in the PEM format OpenSSL writes."""
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
