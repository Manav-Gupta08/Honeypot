import asyncio
import hashlib
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from honeypot.collection import collector as collector_module
from honeypot.collection.collector import Collector
from honeypot.collection.index import SampleIndex
from honeypot.collection.quarantine import Quarantine
from honeypot.common.errors import ConfigurationError, StorageError
from honeypot.common.timeutil import utc_now
from honeypot.config.loader import parse_config
from honeypot.config.models import CollectionConfig
from honeypot.core.engine import Engine
from honeypot.malware_analysis.runner import AnalysisError, SampleAnalyzer
from honeypot.plugins.registry import create_registry
from honeypot.telemetry.events import Endpoint, Event, EventType
from tests.helpers import EventRecorder, RecordingSink, exchange, make_event, wait_for
from tests.samples import DROPPER, EICAR


def upload(data: bytes, *, source: str = "203.0.113.10", **changes: Any) -> Event:
    details = {"filename": "x.sh", "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    return make_event(
        EventType.FILE_UPLOADED,
        data={**details, **changes},
        source=Endpoint(ip=source, port=1),
        session_id=uuid.uuid4(),
    )


class Harness:
    def __init__(self, directory: Path, **settings: Any) -> None:
        self.recorder = EventRecorder()
        self.config = CollectionConfig(
            enabled=True, directory=directory, **{"min_free_bytes": 0, **settings}
        )
        self.collector = Collector(self.config, self.recorder)

    def submit(self, data: bytes, **options: Any) -> Event:
        event = upload(data, **options)
        self.collector.submit(event, data, "x.sh")
        return event

    async def results(self, count: int) -> list[Event]:
        await wait_for(lambda: len(self.recorder.events) >= count, 20)
        assert len(self.recorder.events) == count
        return self.recorder.events

    def index(self) -> SampleIndex:
        index = SampleIndex(self.config.directory)
        index.open(create=False)
        return index


NO_ANALYSIS = {"analysis": {"enabled": False}}


async def test_a_file_is_stored_analysed_and_reported(tmp_path: Path) -> None:
    harness = Harness(tmp_path / "q")
    await harness.collector.start()
    event = harness.submit(DROPPER)
    (result,) = await harness.results(1)
    await harness.collector.stop()
    assert result.type is EventType.SAMPLE_COLLECTED
    assert result.event_id != event.event_id
    assert (result.source, result.session_id) == (event.source, event.session_id)
    assert result.tags == ("verdict:suspicious",)
    data = result.data
    assert data["related_event_id"] == str(event.event_id)
    assert (data["first_seen"], data["stored"], data["analysis"]) == (True, True, "completed")
    assert (data["file_type"], data["rules"]) == ("shell", ["download_and_run"])
    assert {"type": "ip", "value": "203.0.113.9"} in data["indicators"]
    assert Quarantine(harness.config.directory).read(data["sha256"]) == DROPPER


async def test_a_known_file_is_not_analysed_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs = 0
    original = SampleAnalyzer.analyze

    async def count(self: SampleAnalyzer, *arguments: Any) -> Any:
        nonlocal runs
        runs += 1
        return await original(self, *arguments)

    monkeypatch.setattr(SampleAnalyzer, "analyze", count)
    for _ in range(2):  # The second run of the platform knows the file from the index.
        harness = Harness(tmp_path / "q")
        await harness.collector.start()
        harness.submit(EICAR)
        harness.submit(EICAR, source="198.51.100.1")
        events = await harness.results(2)
        await harness.collector.stop()
        assert {event.data["verdict"] for event in events} == {"malicious"}
    assert runs == 1
    assert not events[0].data["first_seen"]
    index = harness.index()
    record = index.get(events[0].data["sha256"])
    index.close()
    assert record is not None
    assert record.deliveries == 4


async def test_a_failed_analysis_is_reported_and_not_repeated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fail(*_: Any) -> Any:
        raise AnalysisError("no")

    monkeypatch.setattr(SampleAnalyzer, "analyze", fail)
    harness = Harness(tmp_path / "q")
    await harness.collector.start()
    harness.submit(DROPPER)
    harness.submit(DROPPER)
    events = await harness.results(2)
    await harness.collector.stop()
    assert [event.data["analysis"] for event in events] == ["failed", "failed"]
    assert events[0].data["stored"]
    assert harness.collector.stats.failed == 1


@pytest.mark.parametrize(
    ("limits", "stored"),
    [
        ({"max_samples": 2}, [True, True, False, False]),
        ({"max_total_bytes": 1500}, [True, False, False, False]),
        ({"max_bytes_per_source": 1500}, [True, False, True, False]),
        ({"min_free_bytes": 1024**4}, [False] * 4),
    ],
)
async def test_limits_of_the_quarantine(
    tmp_path: Path, limits: dict[str, int], stored: list[bool]
) -> None:
    harness = Harness(tmp_path / "q", **NO_ANALYSIS, **limits)
    await harness.collector.start()
    for number, source in enumerate(["203.0.113.1", "203.0.113.1", "203.0.113.2", "203.0.113.1"]):
        harness.submit(b"%d" % number * 1000, source=source)
    events = await harness.results(4)
    await harness.collector.stop()
    assert [event.data["stored"] for event in events] == stored
    assert {event.data["analysis"] for event in events} == {"skipped"}
    assert harness.collector.stats.not_stored == stored.count(False)


async def test_limits_of_the_queue(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(collector_module, "MAX_QUEUED", 5)
    monkeypatch.setattr(collector_module, "MAX_QUEUED_PER_SOURCE", 3)
    harness = Harness(tmp_path / "q", **NO_ANALYSIS, max_sample_bytes=1024)
    await harness.collector.start()
    harness.submit(b"")
    harness.submit(b"x" * 1025)
    for number in range(4):
        harness.submit(b"a%d" % number)
    for number in range(3):
        harness.submit(b"b%d" % number, source="198.51.100.1")
    await harness.collector.stop()
    assert len(harness.recorder.events) == 5
    stats = harness.collector.stats
    assert (stats.collected, stats.dropped) == (5, 3)


async def test_a_file_larger_than_the_queue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(collector_module, "MAX_QUEUED_BYTES", 1000)
    harness = Harness(tmp_path / "q", **NO_ANALYSIS)
    await harness.collector.start()
    harness.submit(b"x" * 2000)
    harness.submit(b"y")
    await harness.collector.stop()
    assert [event.data["size"] for event in harness.recorder.events] == [2000]
    assert harness.collector.stats.dropped == 1


async def test_waiting_files_are_stored_when_the_platform_stops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def hang(*_: Any) -> Any:
        await asyncio.sleep(60)

    monkeypatch.setattr(SampleAnalyzer, "analyze", hang)
    monkeypatch.setattr(collector_module, "STOP_GRACE_SECONDS", 0.1)
    harness = Harness(tmp_path / "q")
    await harness.collector.start()
    for number in range(5):
        harness.submit(b"file %d" % number)
    await asyncio.sleep(0.1)
    await asyncio.wait_for(harness.collector.stop(), 5)
    harness.submit(b"too late")
    assert [event.data["analysis"] for event in harness.recorder.events] == ["skipped"] * 5
    assert all(event.data["stored"] for event in harness.recorder.events)
    index = harness.index()
    assert len(index.outdated("any")) == 5  # "honeypot samples rescan" finds them
    index.close()


async def test_old_content_is_deleted_and_the_report_kept(tmp_path: Path) -> None:
    harness = Harness(tmp_path / "q", retention_days=30, **NO_ANALYSIS)
    quarantine = Quarantine(harness.config.directory)
    quarantine.create()
    index = SampleIndex(harness.config.directory)
    index.open(create=True)
    names = []
    for data, age in ((b"old", 40), (b"recent", 10)):
        name = hashlib.sha256(data).hexdigest()
        event = upload(data).model_copy(update={"timestamp": utc_now() - timedelta(days=age)})
        index.add_sighting(event, name, len(data), None)
        quarantine.store(name, data)
        index.set_stored(name, True)
        names.append(name)
    index.close()
    await harness.collector.start()
    await wait_for(lambda: harness.collector.stats.expired == 1)
    await harness.collector.stop()
    assert not quarantine.path(names[0]).exists()
    assert quarantine.read(names[1]) == b"recent"
    index = harness.index()
    record = index.get(names[0])
    index.close()
    assert record is not None
    assert not record.stored


async def test_a_file_that_was_deleted_is_stored_again(tmp_path: Path) -> None:
    harness = Harness(tmp_path / "q", **NO_ANALYSIS)
    await harness.collector.start()
    harness.submit(b"data")
    (first,) = await harness.results(1)
    index = harness.index()
    index.set_stored(first.data["sha256"], False)
    index.close()
    Quarantine(harness.config.directory).remove(first.data["sha256"])
    harness.submit(b"data")
    second = (await harness.results(2))[1]
    await harness.collector.stop()
    assert (second.data["first_seen"], second.data["stored"]) == (False, True)


async def test_a_quarantine_that_cannot_be_used_stops_the_start(tmp_path: Path) -> None:
    (tmp_path / "file").write_text("")
    with pytest.raises(StorageError, match="cannot create quarantine"):
        await Harness(tmp_path / "file" / "q").collector.start()
    with pytest.raises(ConfigurationError, match="YARA rules not found"):
        await Harness(
            tmp_path / "q", analysis={"rules": [tmp_path / "missing.yar"]}
        ).collector.start()
    broken = tmp_path / "broken.yar"
    broken.write_text("rule broken {")
    with pytest.raises(ConfigurationError, match="invalid YARA rules"):
        await Harness(tmp_path / "q", analysis={"rules": [broken]}).collector.start()


async def test_the_engine_collects_uploads(tmp_path: Path) -> None:
    config = parse_config(
        {
            "collection": {"enabled": True, "min_free_bytes": 0},
            "honeypots": [
                {"plugin": "http", "listen": [{"host": "127.0.0.1", "port": 0}]},
            ],
        },
        base_dir=tmp_path,
    )
    sink = RecordingSink()
    engine = Engine(config, create_registry(include_entry_points=False), sinks=[sink])
    await engine.start()
    port = engine.plugins[0].plugin.listeners[0].addresses[0][1]  # type: ignore[union-attr]
    status = await engine.status()
    assert status.healthy
    assert status.to_dict()["collection"]["running"]
    body = b"--b\r\nContent-Disposition: form-data; name=f; filename=a.sh\r\n\r\n%s\r\n--b--\r\n"
    body %= DROPPER
    await exchange(
        port,
        b"POST /upload.php HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
        b"Content-Type: multipart/form-data; boundary=b\r\nContent-Length: %d\r\n\r\n%s"
        % (len(body), body),
    )
    await wait_for(lambda: sink.of_type(EventType.SAMPLE_COLLECTED), 20)
    await engine.stop()
    (event,) = sink.of_type(EventType.SAMPLE_COLLECTED)
    (uploaded,) = sink.of_type(EventType.FILE_UPLOADED)
    assert event.data["sha256"] == uploaded.data["sha256"]
    assert event.data["related_event_id"] == str(uploaded.event_id)
    assert (tmp_path / "quarantine" / "samples.db").exists()


async def test_a_broken_collection_stops_the_engine(tmp_path: Path) -> None:
    (tmp_path / "quarantine").write_text("a file")
    config = parse_config(
        {"collection": {"enabled": True}, "honeypots": [{"plugin": "http"}]}, base_dir=tmp_path
    )
    sink = RecordingSink()
    engine = Engine(config, create_registry(include_entry_points=False), sinks=[sink])
    with pytest.raises(StorageError):
        await engine.start()
    assert sink.closed
