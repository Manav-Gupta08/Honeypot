"""Event sinks and the factory that builds them from configuration."""

from honeypot.config.models import ConsoleSinkConfig, JsonlSinkConfig, SinkConfig, SqliteSinkConfig
from honeypot.telemetry.sinks.base import EventSink
from honeypot.telemetry.sinks.console import ConsoleSink
from honeypot.telemetry.sinks.jsonl import JsonlSink
from honeypot.telemetry.sinks.sqlite import SqliteSink


def build_sink(config: SinkConfig) -> EventSink:
    if isinstance(config, ConsoleSinkConfig):
        return ConsoleSink()
    if isinstance(config, JsonlSinkConfig):
        return JsonlSink(config.path)
    if isinstance(config, SqliteSinkConfig):
        return SqliteSink(config.path)
    raise TypeError(f"unsupported sink configuration: {config!r}")


__all__ = ["ConsoleSink", "EventSink", "JsonlSink", "SqliteSink", "build_sink"]
