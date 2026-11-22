"""Sink interface for delivering events to storage or external systems."""

from abc import ABC, abstractmethod
from collections.abc import Sequence

from honeypot.telemetry.events import Event


class EventSink(ABC):
    """Destination for batches of events.

    ``write`` may raise to signal a failure; the pipeline retries with backoff.
    Implementations must therefore tolerate receiving the same batch more than once.
    """

    name: str

    async def open(self) -> None:  # noqa: B027 - optional hook
        """Prepare the sink. Called once before the first write."""

    @abstractmethod
    async def write(self, events: Sequence[Event]) -> None:
        """Persist or forward a batch of events."""

    async def close(self) -> None:  # noqa: B027 - optional hook
        """Release resources. Called once after the last write."""
