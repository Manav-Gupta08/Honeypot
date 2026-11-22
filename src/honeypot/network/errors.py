"""Errors raised by the connection layer and the reasons sessions end."""

from enum import StrEnum

from honeypot.common.errors import HoneypotError


class ListenerError(HoneypotError):
    """A listener could not be started."""


class IdleTimeoutError(HoneypotError):
    """The peer sent nothing, or stopped reading, for longer than the idle timeout."""


class ByteLimitError(HoneypotError):
    """The peer sent more data than a single session is allowed to."""


class CloseReason(StrEnum):
    COMPLETED = "completed"
    IDLE_TIMEOUT = "idle_timeout"
    SESSION_TIMEOUT = "session_timeout"
    BYTE_LIMIT = "byte_limit"
    CONNECTION_ERROR = "connection_error"
    HANDLER_ERROR = "handler_error"
    SHUTDOWN = "shutdown"
