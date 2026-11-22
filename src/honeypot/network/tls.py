"""TLS context construction for listeners."""

import ssl

from honeypot.common.errors import ConfigurationError
from honeypot.config.models import TLSConfig


def create_server_context(tls: TLSConfig) -> ssl.SSLContext:
    """Build a server-side TLS context using the platform's secure defaults."""
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    try:
        context.load_cert_chain(certfile=tls.certificate, keyfile=tls.private_key)
    except (OSError, ssl.SSLError) as exc:
        raise ConfigurationError(
            f"cannot load TLS certificate {tls.certificate} with key {tls.private_key}: {exc}"
        ) from exc
    return context
