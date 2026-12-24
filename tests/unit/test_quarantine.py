import hashlib
import sqlite3
import stat
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest

from honeypot.collection import index as index_module
from honeypot.collection.index import SampleIndex
from honeypot.collection.quarantine import Quarantine
from honeypot.common.errors import StorageError
from honeypot.common.timeutil import utc_now
from honeypot.malware_analysis.analyzer import analyze
from honeypot.malware_analysis.report import AnalysisReport
from honeypot.telemetry.events import Endpoint, EventType
from tests.helpers import make_event
from tests.samples import DROPPER, elf, tar


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def quarantine(tmp_path: Path) -> Quarantine:
    result = Quarantine(tmp_path / "q")
    result.create()
    return result


@pytest.fixture
def index(quarantine: Quarantine) -> Iterator[SampleIndex]:
    result = SampleIndex(quarantine.directory)
    result.open(create=True)
    yield result
    result.close()


def sight(
    index: SampleIndex, data: bytes, *, source: str = "203.0.113.10", age_days: float = 0
) -> str:
    event = make_event(
        EventType.FILE_UPLOADED,
        data={"filename": "x", "size": len(data), "sha256": digest(data)},
        source=Endpoint(ip=source, port=1),
        timestamp=utc_now() - timedelta(days=age_days),
    )
    index.add_sighting(event, digest(data), len(data), "x")
    return digest(data)


def report(data: bytes) -> AnalysisReport:
    return AnalysisReport.model_validate(analyze(data))


def test_samples_are_unreadable_as_they_are(quarantine: Quarantine) -> None:
    data = elf(b"payload" * 50)
    name = digest(data)
    quarantine.store(name, data)
    path = quarantine.path(name)
    raw = path.read_bytes()
    assert b"ELF" not in raw
    assert b"payload" not in raw
    assert raw.startswith(b"HONEYPOT-QUARANTINE-1\n")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(quarantine.directory.stat().st_mode) == 0o700
    assert quarantine.read(name) == data
    assert [item.name for item in path.parent.iterdir()] == [path.name]


def test_only_hashes_name_a_file(quarantine: Quarantine) -> None:
    for name in ("", "../../etc/passwd", "A" * 64, "a" * 63, "a" * 64 + "\n"):
        with pytest.raises(ValueError, match="SHA-256"):
            quarantine.path(name)


def test_damage_and_absence_are_noticed(quarantine: Quarantine) -> None:
    name = digest(b"data")
    with pytest.raises(StorageError, match="not in the quarantine"):
        quarantine.read(name)
    quarantine.store(name, b"data")
    path = quarantine.path(name)
    path.write_bytes(path.read_bytes()[:-1])
    with pytest.raises(StorageError, match="damaged"):
        quarantine.read(name)
    quarantine.remove(name)
    quarantine.remove(name)
    assert not path.exists()


def test_deliveries_of_one_sample(index: SampleIndex) -> None:
    name = sight(index, b"one", age_days=3)
    sight(index, b"one", source="198.51.100.1", age_days=1)
    record = index.get(name)
    assert record is not None
    assert (record.deliveries, record.stored, record.analysis) == (2, False, "skipped")
    assert record.first_seen < record.last_seen
    assert [item.source_ip for item in index.sightings(name)] == ["198.51.100.1", "203.0.113.10"]


def test_only_so_many_deliveries_are_kept(
    index: SampleIndex, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(index_module, "MAX_SIGHTINGS", 3)
    for _ in range(5):
        name = sight(index, b"one")
    record = index.get(name)
    assert record is not None
    assert record.deliveries == 5
    assert len(index.sightings(name)) == 3


def test_samples_are_found_by_the_start_of_their_hash(index: SampleIndex) -> None:
    name = sight(index, b"one")
    assert index.find(name[:8].upper()).sha256 == name
    with pytest.raises(StorageError, match="no sample"):
        index.find("0" * 64)
    for bad in ("", "*", "a%", "xyz"):
        with pytest.raises(StorageError, match="name a sample"):
            index.find(bad)
    starts = [sight(index, b"%d" % number)[0] for number in range(17)]
    shared = next(start for start in starts if starts.count(start) > 1)
    with pytest.raises(StorageError, match="more than one"):
        index.find(shared)


def test_filters(index: SampleIndex) -> None:
    program, script = sight(index, elf()), sight(index, DROPPER, source="198.51.100.1")
    for data in (elf(), DROPPER):
        index.set_analysis(digest(data), "completed", "r1", report(data))

    def names(**filters: str) -> list[str]:
        return [item.sha256 for item in index.list_samples(limit=10, **filters)]

    assert names() == [script, program]
    assert names(file_type="elf") == [program]
    assert names(verdict="unknown") == [script, program]
    assert names(verdict="malicious") == []
    assert names(source_ip="198.51.100.1") == [script]
    assert len(index.list_samples(limit=1)) == 1


def test_relations(index: SampleIndex) -> None:
    archive = tar({"run.sh": DROPPER})
    other = DROPPER + b"# changed\n"
    outer, inner = sight(index, archive), sight(index, DROPPER, source="198.51.100.1")
    changed = sight(index, other, source="192.0.2.1")
    neighbour = sight(index, b"note", source="192.0.2.1")
    for data in (archive, DROPPER, other):
        index.set_analysis(digest(data), "completed", "r1", report(data))
    assert [(item.sha256, item.reason) for item in index.related(inner)] == [
        (outer, "contains it: run.sh"),
        (changed, "same indicators: 203.0.113.9 and 1 more"),
    ]
    assert index.related(outer)[0].reason == "lies in it: run.sh"
    assert (neighbour, "same source: 192.0.2.1") in [
        (item.sha256, item.reason) for item in index.related(changed)
    ]
    assert len(index.related(inner, limit=1)) == 1


def test_usage_retention_and_outdated_reports(index: SampleIndex) -> None:
    old, new = sight(index, b"old!", age_days=10), sight(index, b"new", source="192.0.2.1")
    assert index.usage() == (0, 0)
    for name in (old, new):
        index.set_stored(name, True)
    assert index.usage() == (2, 7)
    assert index.usage("192.0.2.1") == (1, 3)
    assert index.stored_before(utc_now() - timedelta(days=5)) == [old]
    index.set_analysis(new, "completed", "r1", report(b"new"))
    assert index.outdated("r1") == [old]
    assert index.outdated("r2") == [old, new]
    assert index.outdated("r1", everything=True) == [old, new]
    index.set_stored(old, False)
    assert index.outdated("r2") == [new]


def test_deleting_removes_all_traces(index: SampleIndex, quarantine: Quarantine) -> None:
    name = sight(index, DROPPER)
    index.set_analysis(name, "completed", "r1", report(DROPPER))
    index.delete(name)
    assert index.get(name) is None
    index.close()
    connection = sqlite3.connect(quarantine.directory / "samples.db")
    for table in ("samples", "sightings", "members", "indicators"):
        assert connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone() == (0,)  # noqa: S608
    connection.close()


def test_names_that_sqlite_cannot_store(index: SampleIndex) -> None:
    event = make_event(
        EventType.FILE_UPLOADED, data={"filename": "x", "size": 1, "sha256": digest(b"x")}
    )
    index.add_sighting(event, digest(b"x"), 1, "a\udcffb")
    assert index.sightings(digest(b"x"))[0].filename == "a?b"


def test_an_index_of_a_later_version_is_refused(index: SampleIndex, quarantine: Quarantine) -> None:
    index.close()
    connection = sqlite3.connect(quarantine.directory / "samples.db")
    connection.execute("PRAGMA user_version = 99")
    connection.close()
    with pytest.raises(StorageError, match="newer than"):
        index.open(create=False)


def test_a_missing_index_is_not_created_by_readers(tmp_path: Path) -> None:
    with pytest.raises(StorageError, match="no samples have been collected"):
        SampleIndex(tmp_path).open(create=False)
    assert list(tmp_path.iterdir()) == []
