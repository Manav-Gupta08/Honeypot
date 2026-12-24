"""Human-readable event summaries written through the logging system."""

import logging
from collections.abc import Sequence

from honeypot.common.text import escape_control, truncate
from honeypot.telemetry.events import Event, EventType
from honeypot.telemetry.sinks.base import EventSink

event_logger = logging.getLogger("honeypot.events")

_SUMMARY_LIMIT = 300


def summarize(event: Event) -> str:
    """Return a one-line description of an event with control characters escaped."""
    data = event.data
    match event.type:
        case EventType.REQUEST_RECEIVED:
            text = f"{data['method']} {data['target']}"
        case EventType.AUTHENTICATION_ATTEMPT:
            text = f"method={data['method']} username={data['username']!r}"
            if data.get("domain") is not None:
                text += f" domain={data['domain']!r}"
            if data.get("password") is not None:
                text += f" password={data['password']!r}"
            if data.get("key_fingerprint") is not None:
                text += f" key={data['key_fingerprint']}"
        case EventType.AUTHENTICATION_SUCCESS:
            text = f"method={data['method']} username={data['username']!r}"
        case EventType.EXPLOIT_ATTEMPT:
            text = (
                f"{data['category']} rule={data['rule_id']} "
                f"confidence={data['confidence']} location={data['location']}"
            )
        case EventType.SERVICE_ENUMERATED:
            text = f"{data['category']} {data['resource']}"
        case EventType.PROTOCOL_VIOLATION:
            text = str(data["reason"])
        case EventType.CONNECTION_CLOSED | EventType.SESSION_ENDED:
            text = f"reason={data['reason']} duration={data['duration_seconds']:.2f}s"
        case EventType.FILE_UPLOADED | EventType.FILE_DOWNLOADED:
            text = f"{data.get('filename')!r} size={data['size']} sha256={data['sha256']}"
        case EventType.COMMAND_EXECUTED:
            text = str(data["command"])
            if data.get("prompt") is not None:
                text += f" (answer to {data['prompt']!r})"
        case EventType.CLIENT_IDENTIFIED:
            text = str(data["software"])
        case EventType.QUERY_RECEIVED:
            text = (
                f"{data['name']} {data['query_class']} {data['query_type']} "
                f"rcode={data['response_code']}"
            )
        case EventType.DATABASE_QUERY:
            text = data["statement"]
            if data.get("database") is not None:
                text = f"[{data['database']}] {text}"
            if data.get("error") is not None:
                text += f" -> error: {data['error']}"
        case EventType.EMAIL_RECEIVED:
            text = (
                f"from={data.get('mail_from')!r} to={len(data['recipients'])} recipient(s) "
                f"subject={data.get('subject')!r} size={data['size']}"
            )
        case EventType.CANARY_TRIGGERED:
            text = f"{data['canary']} in {data['field']}"
            if data.get("issued_to") is not None:
                text += f", issued to {data['issued_to']}"
        case EventType.SAMPLE_COLLECTED:
            text = f"{data['verdict'] or data['analysis']} sha256={data['sha256']}"
            if data.get("description") is not None:
                text += f" {data['description']}"
            if data["families"] or data["rules"]:
                text += f" [{', '.join([*data['families'], *data['rules']])}]"
        case _:
            text = ""
    return escape_control(truncate(text, _SUMMARY_LIMIT))


def format_event(event: Event) -> str:
    source = f"{event.source.ip}:{event.source.port}" if event.source else "-"
    session = str(event.session_id)[:8] if event.session_id else "-"
    parts = [event.type.value, event.instance, source, f"session={session}"]
    summary = summarize(event)
    if summary:
        parts.append(summary)
    return " ".join(parts)


class ConsoleSink(EventSink):
    name = "console"

    async def write(self, events: Sequence[Event]) -> None:
        for event in events:
            event_logger.info("%s", format_event(event))
