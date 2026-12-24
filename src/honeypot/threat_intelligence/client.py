"""A small HTTPS client for JSON services.

It verifies certificates, follows no redirects, so that a key only ever goes to the
configured service, and limits the time and size of an answer.
"""

import ipaddress
import json
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from email.message import Message
from http.client import HTTPException
from pathlib import Path
from typing import IO, Any
from urllib.parse import urlencode, urlsplit

from honeypot.common.errors import HoneypotError

MAX_ANSWER_BYTES = 32 * 1024 * 1024
MAX_READ_SECONDS = 120.0
MAX_PAUSE_SECONDS = 86_400.0
DEFAULT_PAUSE_SECONDS = 300.0
USER_AGENT = "threat-intelligence-client/1"
"""Says nothing about the sensor."""


class ServiceError(HoneypotError):
    """A threat intelligence service could not be used."""


class RateLimitedError(ServiceError):
    """The service asked for a pause."""

    def __init__(self, message: str, pause_seconds: float) -> None:
        super().__init__(message)
        self.pause_seconds = pause_seconds


@dataclass(frozen=True)
class Reply:
    status: int
    headers: Mapping[str, str]
    """Names are in lower case."""
    data: Any


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: Message,
        newurl: str,
    ) -> None:
        return None


class ServiceClient:
    def __init__(
        self,
        url: str,
        headers: Mapping[str, str],
        *,
        timeout_seconds: float = 15.0,
        ca_file: Path | None = None,
    ) -> None:
        self.url = url.rstrip("/")
        self._headers = {"User-Agent": USER_AGENT, "Accept": "application/json", **headers}
        self._timeout = timeout_seconds
        try:
            context = ssl.create_default_context(cafile=ca_file)
        except (OSError, ssl.SSLError) as exc:
            raise ServiceError(f"cannot use the certificates in {ca_file}: {exc}") from exc
        handlers: list[urllib.request.BaseHandler] = [
            urllib.request.HTTPSHandler(context=context),
            _NoRedirects(),
        ]
        if _is_local(url):
            handlers.append(urllib.request.ProxyHandler({}))
        self._opener = urllib.request.build_opener(*handlers)

    def request(
        self,
        path: str,
        query: Mapping[str, str] | None = None,
        body: Any = None,
        *,
        missing_is_answer: bool = False,
    ) -> Reply:
        """Send one request. ``missing_is_answer`` returns a 404 instead of raising."""
        url = f"{self.url}{path}"
        if query:
            url += f"?{urlencode(query)}"
        data = None
        headers = dict(self._headers)
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        # The configuration only accepts https, and http to this machine.
        request = urllib.request.Request(url, data, headers)  # noqa: S310
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                raw = _read(response)
                return Reply(response.status, _lower(response.headers), _parse(raw))
        except urllib.error.HTTPError as exc:
            with exc:
                if exc.code == 404 and missing_is_answer:
                    return Reply(404, _lower(exc.headers), None)
                raise _status_error(exc) from None
        except TimeoutError:
            raise ServiceError("the service did not answer in time") from None
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, TimeoutError):
                raise ServiceError("the service did not answer in time") from None
            raise ServiceError(f"cannot reach the service: {exc.reason}") from None
        except (OSError, HTTPException) as exc:
            reason = str(exc) or type(exc).__name__
            raise ServiceError(f"the connection failed: {reason}") from None


def _is_local(url: str) -> bool:
    host = urlsplit(url).hostname or ""
    try:
        return host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _lower(headers: Message) -> dict[str, str]:
    return {name.lower(): value for name, value in headers.items()}


def _read(response: Any) -> bytes:
    deadline = time.monotonic() + MAX_READ_SECONDS
    received = bytearray()
    while chunk := response.read1(65536):
        received += chunk
        if len(received) > MAX_ANSWER_BYTES:
            raise ServiceError("the answer is too large")
        if time.monotonic() > deadline:
            raise ServiceError("the service did not finish its answer in time")
    return bytes(received)


def _parse(raw: bytes) -> Any:
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        raise ServiceError("the answer is not valid JSON") from None


def _status_error(error: urllib.error.HTTPError) -> ServiceError:
    if error.code in (401, 403):
        return ServiceError(f"the service refused the credentials (HTTP {error.code})")
    if error.code == 429:
        pause = DEFAULT_PAUSE_SECONDS
        value = error.headers.get("Retry-After", "")
        if value.isascii() and value.isdigit():
            pause = min(float(value[:9]), MAX_PAUSE_SECONDS)
        return RateLimitedError("the service asked for a pause (HTTP 429)", pause)
    if 300 <= error.code < 400:
        return ServiceError(f"the service redirects elsewhere (HTTP {error.code}); check its url")
    return ServiceError(f"the service answered with an error (HTTP {error.code})")
