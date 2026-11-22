"""Event enrichers applied by the pipeline before delivery."""

import ipaddress
from collections.abc import Callable

from honeypot.telemetry.events import Event

Enricher = Callable[[Event], Event]


def classify_source_network(event: Event) -> Event:
    """Tag events whose source is not a globally routable address.

    This makes local testing and internal traffic easy to separate from
    Internet-originated activity.
    """
    if event.source is None:
        return event
    address = ipaddress.ip_address(event.source.ip)
    if address.is_loopback:
        tag = "source:loopback"
    elif not address.is_global:
        tag = "source:non-global"
    else:
        return event
    if tag in event.tags:
        return event
    return event.model_copy(update={"tags": (*event.tags, tag)})


DEFAULT_ENRICHERS: tuple[Enricher, ...] = (classify_source_network,)
