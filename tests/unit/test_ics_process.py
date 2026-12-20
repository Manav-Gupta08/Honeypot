import math
from pathlib import Path
from typing import Any

import pytest
import yaml

from honeypot.deception.ics.process import (
    Memory,
    MemoryState,
    Process,
    Slot,
    decode,
    encode,
)
from honeypot.deception.ics.profile import (
    MAX_PROFILE_BYTES,
    DeviceProfile,
    Point,
    ProfileError,
    builtin_device_profiles,
    load_builtin_device_profile,
    load_device_profile_file,
)

PUMP = Point(name="pump", kind="switch", value=1)
TARGET = Point(name="target", kind="setting", value=2.5)
FLOW = Point(name="flow", kind="measurement", value=100, swing=10, follows="pump")
LEVEL = Point(name="level", kind="measurement", tracks="target", swing=0.1)
RUNNING = Point(name="running", kind="status", value=1, follows="pump")
POINTS = (PUMP, TARGET, FLOW, LEVEL, RUNNING)


def profile(**changes: Any) -> dict[str, Any]:
    return {"name": "test", "points": [{"name": "pump", "kind": "switch"}], **changes}


class TestProcess:
    def test_values_move_around_their_level_and_repeat_for_the_same_moment(self) -> None:
        process = Process(POINTS)
        flows = [process.values({}, now=moment)["flow"] for moment in range(0, 600, 10)]
        assert min(flows) < 95 < 105 < max(flows)
        assert all(90 <= flow <= 110 for flow in flows)
        assert process.values({}, now=77) == Process(POINTS).values({}, now=77)

    def test_switches_and_settings_drive_the_measurements(self) -> None:
        process = Process(POINTS)
        values = process.values({"pump": 0, "target": 9}, now=1)
        assert values["pump"] == values["flow"] == values["running"] == 0
        assert values["level"] == pytest.approx(9, abs=0.11)

    def test_a_stopped_controller_drives_nothing(self) -> None:
        values = Process(POINTS).values({}, running=False, now=1)
        assert (values["pump"], values["flow"], values["running"]) == (1, 0, 0)
        assert values["level"] == pytest.approx(2.5, abs=0.11)


class TestEncoding:
    @pytest.mark.parametrize(
        ("value", "encoding", "data"),
        [
            (1.0, "bool", "01"),
            (258.4, "uint16", "0102"),
            (-1, "int16", "ffff"),
            (-1, "uint16", "0000"),
            (1e9, "uint16", "ffff"),
            (70000, "uint32", "00011170"),
            (-2, "int32", "fffffffe"),
            (1.5, "float32", "3fc00000"),
            (1e300, "float32", "7f7fffff"),
            (math.nan, "uint16", "0000"),
        ],
    )
    def test_encode(self, value: float, encoding: Any, data: str) -> None:
        assert encode(value, encoding).hex() == data

    def test_decode(self) -> None:
        assert decode(b"\x01\x02", "uint16") == 258
        assert decode(b"\x3f\xc0\x00\x00", "float32") == 1.5
        assert decode(b"\x7f\xc0\x00\x00", "float32") == 0
        assert decode(b"\x7f\x80\x00\x00", "float32") == 0


class TestMemory:
    def memory(self) -> Memory:
        return Memory(
            Process(POINTS),
            {"out": 2, "data": 16},
            {
                "out": [Slot(PUMP, 0, "bool", bit=3)],
                "data": [
                    Slot(TARGET, 0, "float32"),
                    Slot(FLOW, 4, "uint16", scale=10),
                    Slot(LEVEL, 6, "float32"),
                ],
            },
        )

    def test_areas_hold_the_values(self) -> None:
        memory, state = self.memory(), MemoryState()
        assert memory.read("out", state) == b"\x08\x00"
        data = memory.read("data", state, now=5)
        assert decode(data[:4], "float32") == 2.5
        flow = memory.values(state, now=5)["flow"]
        assert int.from_bytes(data[4:6], "big") == round(flow * 10)

    def test_a_write_changes_the_process(self) -> None:
        memory, state = self.memory(), MemoryState()
        memory.write("out", 0, b"\x00", state)
        assert memory.values(state)["pump"] == 0
        assert memory.read("data", state)[4:6] == b"\x00\x00"
        memory.write("data", 0, encode(7, "float32"), state)
        assert memory.values(state)["level"] == pytest.approx(7, abs=0.11)

    def test_half_a_number_can_be_written(self) -> None:
        memory, state = self.memory(), MemoryState()
        memory.write("data", 0, b"\x41", state)
        assert memory.read("data", state)[:4] == b"\x41\x20\x00\x00"
        assert memory.values(state)["target"] == 10

    def test_unused_memory_keeps_what_is_written_and_measurements_do_not(self) -> None:
        memory, state = self.memory(), MemoryState()
        memory.write("data", 4, b"\xff" * 12, state)
        data = memory.read("data", state)
        assert data[4:6] != b"\xff\xff"
        assert data[10:] == b"\xff" * 6

    def test_states_are_separate(self) -> None:
        memory = self.memory()
        memory.write("out", 0, b"\x00", MemoryState())
        assert memory.values(MemoryState())["pump"] == 1

    def test_points_in_a_range(self) -> None:
        memory = self.memory()
        assert memory.points("data", 3, 2) == [TARGET, FLOW]
        assert memory.points("data", 10, 6) == []
        assert memory.points("out", 0, 1, bit=3) == [PUMP]
        assert memory.points("out", 0, 1, bit=2) == []


class TestProfiles:
    def test_builtin_profiles(self) -> None:
        assert builtin_device_profiles() == ["air-handling", "pump-station", "water-treatment"]
        for name in builtin_device_profiles():
            assert load_builtin_device_profile(name).name == name

    def test_unknown_builtin_profile(self) -> None:
        with pytest.raises(ProfileError, match="available: air-handling"):
            load_builtin_device_profile("nothing")

    @pytest.mark.parametrize(
        ("changes", "message"),
        [
            ({"points": []}, "at least 1"),
            ({"points": [{"name": "a", "kind": "switch"}] * 2}, "same name"),
            ({"points": [{"name": "a", "kind": "switch", "value": 2}]}, "0 or 1"),
            ({"points": [{"name": "a", "kind": "setting", "swing": 1}]}, "no follows"),
            ({"points": [{"name": "a", "kind": "status", "swing": 1}]}, "no tracks or swing"),
            ({"points": [{"name": "a", "kind": "status", "follows": "b"}]}, "not a switch"),
            ({"points": [{"name": "a", "kind": "measurement", "tracks": "b"}]}, "not a setting"),
        ],
    )
    def test_inconsistent_points(self, changes: dict[str, Any], message: str) -> None:
        with pytest.raises(ValueError, match=message):
            DeviceProfile.model_validate(profile(**changes))

    @pytest.mark.parametrize(
        ("kind", "address", "section", "message"),
        [
            ("switch", {"modbus": {"table": "coil", "address": 0}}, {"modbus": {}}, "as bool"),
            (
                "setting",
                {"modbus": {"table": "coil", "address": 0, "encoding": "bool"}},
                {"modbus": {}},
                "as bool",
            ),
            ("setting", {"modbus": {"table": "holding", "address": 0}}, {}, "no modbus section"),
            (
                "setting",
                {"modbus": {"table": "holding", "address": 1, "encoding": "float32"}},
                {"modbus": {"holding_registers": 2}},
                "outside the holding table",
            ),
            ("switch", {"s7": {"area": "Q", "offset": 0, "encoding": "bool"}}, {}, "has a bit"),
            ("setting", {"s7": {"area": "DB1", "offset": 0}}, {}, "no s7 section"),
            (
                "setting",
                {"s7": {"area": "DB1", "offset": 0}},
                {"s7": {"order_number": "1", "system_name": "a", "module_name": "b",
                        "module_type": "c"}},
                "outside DB1",
            ),
            (
                "setting",
                {"bacnet": {"object": "binary-value", "instance": 1}},
                {},
                "binary BACnet objects",
            ),
            (
                "setting",
                {"bacnet": {"object": "analog-value", "instance": 1}},
                {},
                "no bacnet section",
            ),
        ],
    )  # fmt: skip
    def test_wrong_addresses(
        self, kind: str, address: dict[str, Any], section: dict[str, Any], message: str
    ) -> None:
        points = [{"name": "a", "kind": kind, **address}]
        with pytest.raises(ValueError, match=message):
            DeviceProfile.model_validate(profile(points=points, **section))

    def test_overlapping_addresses(self) -> None:
        points = [
            {
                "name": name,
                "kind": "setting",
                "modbus": {"table": "holding", "address": address, "encoding": "float32"},
            }
            for name, address in (("a", 0), ("b", 1))
        ]
        with pytest.raises(ValueError, match="already used"):
            DeviceProfile.model_validate(profile(points=points, modbus={}))

    def test_profile_files(self, tmp_path: Path) -> None:
        path = tmp_path / "device.yaml"
        path.write_text(yaml.safe_dump(profile()), encoding="utf-8")
        assert load_device_profile_file(path).name == "test"
        path.write_text("a: [", encoding="utf-8")
        with pytest.raises(ProfileError, match="invalid YAML"):
            load_device_profile_file(path)
        path.write_text("name: test", encoding="utf-8")
        with pytest.raises(ProfileError, match="points"):
            load_device_profile_file(path)
        path.write_bytes(b"#" * (MAX_PROFILE_BYTES + 1))
        with pytest.raises(ProfileError, match="larger than"):
            load_device_profile_file(path)
        with pytest.raises(ProfileError, match="not a file"):
            load_device_profile_file(tmp_path / "missing.yaml")
