"""The engine wires configuration, telemetry, sessions and plugins together.

Startup order: sinks and the event pipeline, the malware collection if enabled, the
session manager, then plugins in dependency order. A plugin that fails to start is
recorded as failed and its dependents are skipped; the engine keeps running as long as at
least one plugin is serving. Shutdown runs in reverse: plugins stop (closing their
sessions), any remaining sessions are closed, collected files are stored, and the pipeline
drains before sinks close.
"""

import asyncio
import logging
from collections.abc import Sequence
from contextlib import suppress
from dataclasses import dataclass
from enum import StrEnum

from honeypot.collection.collector import Collector
from honeypot.common.errors import HoneypotError
from honeypot.config.models import AppConfig
from honeypot.core.health import EngineStatus, PluginStatus, write_status_file
from honeypot.network.errors import CloseReason
from honeypot.plugins.base import HealthState, HoneypotPlugin, PluginContext
from honeypot.plugins.registry import PlannedInstance, PluginRegistry
from honeypot.sessions.canary import Canary, CanaryRegistry
from honeypot.sessions.manager import SessionManager
from honeypot.telemetry.pipeline import EventPipeline
from honeypot.telemetry.sinks import EventSink, build_sink

logger = logging.getLogger(__name__)

PLUGIN_STOP_TIMEOUT = 15.0


class EngineError(HoneypotError):
    """The engine could not start."""


class PluginState(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    FAILED = "failed"
    SKIPPED = "skipped"
    STOPPED = "stopped"


@dataclass
class PluginRuntime:
    planned: PlannedInstance
    plugin: HoneypotPlugin | None = None
    state: PluginState = PluginState.PENDING
    error: str = ""


class Engine:
    def __init__(
        self,
        config: AppConfig,
        registry: PluginRegistry,
        *,
        sinks: Sequence[EventSink] | None = None,
    ) -> None:
        self.config = config
        self.registry = registry
        self._sinks = list(sinks) if sinks is not None else None
        self._pipeline: EventPipeline | None = None
        self._collector: Collector | None = None
        self._sessions: SessionManager | None = None
        self._runtimes: list[PluginRuntime] = []
        self._health_task: asyncio.Task[None] | None = None
        self._state = "stopped"

    @property
    def state(self) -> str:
        return self._state

    @property
    def plugins(self) -> list[PluginRuntime]:
        return list(self._runtimes)

    @property
    def pipeline(self) -> EventPipeline:
        if self._pipeline is None:
            raise RuntimeError("engine is not started")
        return self._pipeline

    @property
    def sessions(self) -> SessionManager:
        if self._sessions is None:
            raise RuntimeError("engine is not started")
        return self._sessions

    async def start(self) -> None:
        if self._state != "stopped":
            raise RuntimeError(f"engine cannot start while {self._state}")
        instances = self.config.enabled_honeypots()
        if not instances:
            raise EngineError("no enabled honeypots are configured")
        plan = self.registry.plan(instances, base_dir=self.config.base_dir)
        self._state = "starting"
        telemetry = self.config.telemetry
        sinks = self._sinks if self._sinks is not None else [build_sink(s) for s in telemetry.sinks]
        pipeline = EventPipeline(
            sinks,
            queue_size=telemetry.queue_size,
            batch_size=telemetry.batch_size,
            retry_attempts=telemetry.retry.attempts,
            retry_backoff_seconds=telemetry.retry.backoff_seconds,
            dedup_cache_size=telemetry.dedup_cache_size,
            shutdown_timeout_seconds=telemetry.shutdown_timeout_seconds,
        )
        try:
            await pipeline.start()
        except BaseException:
            self._state = "stopped"
            raise
        self._pipeline = pipeline
        canaries = CanaryRegistry(
            Canary(name=token.name, kind=token.kind, value=token.value)
            for token in self.config.canary_tokens
        )
        self._collector = None
        if self.config.collection.enabled:
            collector = Collector(self.config.collection, pipeline.emit)
            try:
                await collector.start()
            except BaseException:
                await pipeline.stop()
                self._state = "stopped"
                raise
            self._collector = collector
        self._sessions = SessionManager(
            self.config.sensor.id,
            pipeline.emit,
            canaries,
            self._collector.submit if self._collector is not None else None,
        )
        self._runtimes = [PluginRuntime(planned=item) for item in plan]
        for runtime in self._runtimes:
            await self._start_plugin(runtime)
        if not any(runtime.state is PluginState.RUNNING for runtime in self._runtimes):
            await self.stop()
            failures = "; ".join(
                f"{runtime.planned.name}: {runtime.error}" for runtime in self._runtimes
            )
            raise EngineError(f"no honeypot could be started ({failures})")
        self._state = "running"
        self._health_task = asyncio.create_task(self._health_loop(), name="engine-health")
        await self._publish_status()

    async def stop(self) -> None:
        if self._state == "stopped":
            return
        self._state = "stopping"
        if self._health_task is not None:
            self._health_task.cancel()
            with suppress(asyncio.CancelledError):
                await self._health_task
            self._health_task = None
        for runtime in reversed(self._runtimes):
            if runtime.plugin is None or runtime.state is not PluginState.RUNNING:
                continue
            try:
                async with asyncio.timeout(PLUGIN_STOP_TIMEOUT):
                    await runtime.plugin.stop()
                runtime.state = PluginState.STOPPED
            except Exception as exc:
                runtime.state = PluginState.FAILED
                runtime.error = f"stop failed: {exc}"
                logger.exception("honeypot %s did not stop cleanly", runtime.planned.name)
        if self._sessions is not None:
            remaining = self._sessions.close_all(CloseReason.SHUTDOWN.value)
            if remaining:
                logger.warning("closed %d session(s) left open by plugins", remaining)
        await self._publish_status()
        if self._collector is not None:
            await self._collector.stop()
        if self._pipeline is not None:
            await self._pipeline.stop()
            stats = self._pipeline.stats
            logger.info(
                "telemetry: %d accepted, %d dropped, %d failed deliveries",
                stats.accepted,
                stats.dropped,
                stats.failed,
            )
        self._state = "stopped"

    async def status(self) -> EngineStatus:
        statuses: list[PluginStatus] = []
        healthy = self._state == "running"
        for runtime in self._runtimes:
            if runtime.plugin is not None and runtime.state is PluginState.RUNNING:
                try:
                    report = await runtime.plugin.health()
                except Exception as exc:
                    logger.exception("health check for %s failed", runtime.planned.name)
                    statuses.append(self._plugin_status(runtime, "failed", str(exc)))
                    healthy = False
                    continue
                if report.state not in (HealthState.HEALTHY, HealthState.DEGRADED):
                    healthy = False
                statuses.append(
                    self._plugin_status(runtime, report.state.value, report.detail, report.metrics)
                )
            else:
                if runtime.state is not PluginState.STOPPED:
                    healthy = False
                statuses.append(self._plugin_status(runtime, "unavailable", runtime.error))
        pipeline_stats: dict[str, object] = {}
        if self._pipeline is not None:
            pipeline_stats = self._pipeline.stats.as_dict()
            pipeline_stats["queue_depth"] = self._pipeline.queue_depth
            pipeline_stats["running"] = self._pipeline.running
            if self._state == "running" and not self._pipeline.running:
                healthy = False
        if self._collector is not None and self._state == "running":
            healthy = healthy and self._collector.running
        return EngineStatus(
            state=self._state,
            healthy=healthy,
            plugins=tuple(statuses),
            pipeline=pipeline_stats,
            active_sessions=self._sessions.active_count if self._sessions else 0,
            collection=self._collector.status() if self._collector is not None else None,
        )

    async def _start_plugin(self, runtime: PluginRuntime) -> None:
        planned = runtime.planned
        failed_dependencies = [
            other.planned.name
            for other in self._runtimes
            if other.planned.plugin.metadata.id in planned.plugin.metadata.dependencies
            and other.state is not PluginState.RUNNING
        ]
        if failed_dependencies:
            runtime.state = PluginState.SKIPPED
            runtime.error = f"dependencies not running: {', '.join(failed_dependencies)}"
            logger.error("skipping honeypot %s: %s", planned.name, runtime.error)
            return
        context = PluginContext(
            metadata=planned.plugin.metadata,
            instance=planned.config,
            settings=planned.settings,
            sensor_id=self.config.sensor.id,
            sessions=self.sessions,
        )
        try:
            plugin = planned.plugin(context)
            await plugin.start()
        except Exception as exc:
            runtime.state = PluginState.FAILED
            runtime.error = str(exc) or type(exc).__name__
            if isinstance(exc, HoneypotError):
                logger.error("honeypot %s failed to start: %s", planned.name, exc)
            else:
                logger.exception("honeypot %s failed to start", planned.name)
            return
        runtime.plugin = plugin
        runtime.state = PluginState.RUNNING
        logger.info(
            "started honeypot %s (plugin %s %s)",
            planned.name,
            planned.plugin.metadata.id,
            planned.plugin.metadata.version,
        )

    async def _health_loop(self) -> None:
        while True:
            await asyncio.sleep(self.config.health.interval_seconds)
            try:
                status = await self._publish_status()
            except Exception:
                logger.exception("failed to publish engine status")
                continue
            if not status.healthy:
                problems = [
                    f"{plugin.instance}={plugin.health}"
                    for plugin in status.plugins
                    if plugin.health not in ("healthy", "degraded")
                ]
                logger.warning(
                    "engine is unhealthy: %s", ", ".join(problems) or "pipeline or collection"
                )

    async def _publish_status(self) -> EngineStatus:
        status = await self.status()
        path = self.config.health.status_file
        if path is not None:
            try:
                await asyncio.to_thread(write_status_file, path, status)
            except OSError as exc:
                logger.error("cannot write status file %s: %s", path, exc)
        return status

    @staticmethod
    def _plugin_status(
        runtime: PluginRuntime,
        health: str,
        detail: str,
        metrics: dict[str, object] | None = None,
    ) -> PluginStatus:
        return PluginStatus(
            instance=runtime.planned.name,
            plugin=runtime.planned.plugin.metadata.id,
            state=runtime.state.value,
            health=health,
            detail=detail,
            metrics=dict(metrics or {}),
        )
