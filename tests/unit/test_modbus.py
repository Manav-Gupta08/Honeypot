import struct
from typing import Any

import pytest
from pydantic import ValidationError

from honeypot.deception.ics.modbus.codec import (
    Header,
    ModbusFrameError,
    frame,
    function_name,
    pack_bits,
    parse_header,
    unpack_bits,
)
from honeypot.deception.ics.modbus.device import Controller, DeviceState, Request
from honeypot.deception.ics.modbus.plugin import SCAN_THRESHOLD, ScanDetector
from honeypot.deception.ics.modbus.settings import ModbusSettings
from honeypot.deception.ics.profile import load_builtin_device_profile

CONTROLLER = Controller(load_builtin_device_profile("pump-station"))


def ask(
    function: int, data: str, state: DeviceState | None = None, *, unit: int = 1
) -> tuple[str | None, Request]:
    request = Request(unit, function, bytes.fromhex(data))
    answer = CONTROLLER.handle(request, state or DeviceState())
    return (None if answer is None else answer.hex()), request


class TestCodec:
    def test_header(self) -> None:
        header = parse_header(bytes.fromhex("00070000000601"))
        assert header == Header(transaction=7, unit=1, pdu_length=5)
        assert frame(header, b"\x03\x00").hex() == "0007000000030103" + "00"

    @pytest.mark.parametrize("data", ["00070001000601", "00070000000101", "0007000000ff01"])
    def test_malformed_header(self, data: str) -> None:
        with pytest.raises(ModbusFrameError):
            parse_header(bytes.fromhex(data))

    def test_bits(self) -> None:
        bits = bytes([1, 0, 1, 1, 0, 0, 1, 1, 1, 1])
        assert pack_bits(bits) == b"\xcd\x03"
        assert unpack_bits(b"\xcd\x03", 10) == bits

    def test_function_names(self) -> None:
        assert function_name(3) == "READ HOLDING REGISTERS"
        assert function_name(99) == "FUNCTION 99"


class TestReading:
    def test_coils_and_inputs(self) -> None:
        assert ask(1, "00000004")[0] == "01010d"
        assert ask(2, "00000004")[0] == "020105"

    def test_registers(self) -> None:
        assert ask(3, "00000003")[0] == "030600f001680050"
        answer, request = ask(4, "00000002")
        assert answer is not None
        assert answer.startswith("0404")
        level, flow = struct.unpack(">HH", bytes.fromhex(answer)[2:])
        assert 228 <= level <= 252
        assert 1600 <= flow <= 2040
        assert request.arguments == "address=0 quantity=2"
        assert request.tag == "ics:read"

    @pytest.mark.parametrize(
        ("function", "data", "answer"),
        [
            (1, "000007d1", "8103"),
            (1, "00000000", "8103"),
            (1, "00ff0002", "8102"),
            (3, "0000007e", "8303"),
            (3, "ffff0001", "8302"),
            (3, "0000", "8303"),
            (99, "", "e301"),
            (0, "", "8001"),
        ],
    )
    def test_refused_requests(self, function: int, data: str, answer: str) -> None:
        assert ask(function, data)[0] == answer

    def test_units(self) -> None:
        assert ask(3, "00000001", unit=2)[0] == "830b"
        for unit in (0, 1, 255):
            assert ask(3, "00000001", unit=unit)[0] == "030200f0"


class TestWriting:
    def test_stopping_a_pump_stops_its_flow(self) -> None:
        state = DeviceState()
        answer, request = ask(5, "00000000", state)
        assert answer == "0500000000"
        assert request.finding is not None
        assert request.finding.rule_id == "modbus-write"
        assert request.finding.evidence == "pump_1_run (Run pump 1): coil 0 = 0"
        assert request.tag == "ics:write"
        assert ask(4, "00020001", state)[0] == "04020000"
        assert ask(2, "00000001", state)[0] == "020100"

    def test_setpoint_moves_the_level(self) -> None:
        state = DeviceState()
        assert ask(6, "000001f4", state)[0] == "06000001f4"
        answer, _ = ask(4, "00000001", state)
        assert answer is not None
        assert 488 <= int(answer[4:], 16) <= 512

    def test_several_values(self) -> None:
        state = DeviceState()
        assert ask(16, "0064000204000a0102", state)[0] == "1000640002"
        assert ask(3, "00640002", state)[0] == "0304000a0102"
        assert ask(15, "000a000a02cd01", state)[0] == "0f000a000a"
        assert ask(1, "000a000a", state)[0] == "0102cd01"

    def test_mask_and_exchange(self) -> None:
        state = DeviceState()
        ask(6, "00640012", state)
        assert ask(22, "006400f20025", state)[0] == "16006400f20025"
        assert ask(3, "00640001", state)[0] == "03020017"
        assert ask(23, "006400010065000102beef", state)[0] == "17020017"
        assert ask(3, "00650001", state)[0] == "0302beef"

    def test_writing_unused_memory_names_no_point(self) -> None:
        _, request = ask(6, "00640001")
        assert request.finding is not None
        assert request.finding.evidence == "holding register 100 = 1"

    @pytest.mark.parametrize(
        ("function", "data", "answer"),
        [
            (5, "00001234", "8503"),
            (5, "0100ff00", "8502"),
            (6, "02000001", "8602"),
            (15, "0000000a01cd", "8f03"),
            (15, "0000", "8f03"),
            (16, "000000020400", "9003"),
            (16, "01ff000204aaaabbbb", "9002"),
            (22, "0200ffff0000", "9602"),
            (23, "00000001000000010101", "9703"),
            (23, "0200000100000001020001", "9702"),
        ],
    )
    def test_refused_writes_change_nothing(self, function: int, data: str, answer: str) -> None:
        state = DeviceState()
        got, request = ask(function, data, state)
        assert got == answer
        assert request.finding is None
        assert request.tag == "ics:write"
        assert not state.memory.written


class TestDevice:
    def test_identification(self) -> None:
        answer, request = ask(43, "0e0100")
        assert answer is not None
        data = bytes.fromhex(answer)
        assert data[:7].hex() == "2b0e0181000003"
        assert b"Schneider Electric" in data
        assert b"BMX P34 2020" in data
        assert request.enumeration is not None
        assert request.enumeration.rule_id == "modbus-identification"
        assert ask(43, "0e0402")[0] == "2b0e0481000001" + "0204" + b"v2.9".hex()
        assert ask(43, "0e0409")[0] == "ab02"
        assert ask(43, "0e0900")[0] == "ab03"
        assert ask(43, "0d0000")[0] == "ab01"

    def test_server_id(self) -> None:
        answer, _ = ask(17, "")
        assert answer is not None
        assert bytes.fromhex(answer)[4:] == b"Schneider Electric BMX P34 2020 v2.9"

    def test_device_without_identification(self) -> None:
        controller = Controller(load_builtin_device_profile("water-treatment"))
        for function, data in ((43, b"\x0e\x01\x00"), (17, b"")):
            request = Request(1, function, data)
            assert controller.handle(request, DeviceState()) == bytes([function | 0x80, 1])
            assert request.enumeration is not None

    def test_diagnostics(self) -> None:
        state = DeviceState()
        assert ask(8, "0000beef", state)[0] == "080000beef"
        ask(99, "", state)
        assert ask(8, "000d0000", state)[0] == "08000d0001"
        assert ask(8, "000b0000", state)[0] == "08000b0004"
        assert ask(8, "000a0000", state)[0] == "08000a0000"
        assert ask(8, "000b0000", state)[0] == "08000b0001"
        assert ask(8, "00", state)[0] == "8803"
        assert ask(8, "00630000", state)[0] == "8801"

    def test_listen_only_lasts_until_a_restart(self) -> None:
        state = DeviceState()
        answer, request = ask(8, "00040000", state)
        assert answer is None
        assert request.finding is not None
        assert request.finding.rule_id == "modbus-listen-only"
        assert ask(3, "00000001", state)[0] is None
        ignored, request = ask(6, "00000001", state)
        assert ignored is None
        assert request.finding is not None
        assert ask(8, "00010000", state)[0] is None
        assert ask(3, "00000001", state)[0] == "030200f0"

    def test_controller_programming(self) -> None:
        answer, request = ask(90, "0002")
        assert answer == "da01"
        assert request.finding is not None
        assert request.finding.rule_id == "modbus-umas"


class TestScans:
    def scan(self, requests: list[tuple[int, int, bytes]]) -> list[str]:
        detector = ScanDetector()
        found = []
        for unit, function, data in requests:
            request = Request(unit, function, data)
            answer = CONTROLLER.handle(request, DeviceState())
            found += [item.rule_id for item in detector.observe(request, answer)]
        return found

    def test_scans_are_reported_once(self) -> None:
        count = SCAN_THRESHOLD + 3
        read = b"\x00\x00\x00\x01"
        assert self.scan([(unit, 3, read) for unit in range(1, count)]) == ["modbus-unit-scan"]
        assert self.scan([(1, code, b"") for code in range(60, 60 + count)]) == [
            "modbus-function-scan"
        ]
        far = [(1, 3, struct.pack(">HH", 1000 + index, 1)) for index in range(count)]
        assert self.scan(far) == ["modbus-address-scan"]
        assert self.scan([(1, 3, read)] * count) == []


class TestSettings:
    @pytest.mark.parametrize(
        ("settings", "message"),
        [
            ({"device_profile": "nothing"}, "unknown device profile"),
            ({"device_profile": "pump-station", "device_profile_path": "/x"}, "not both"),
            ({"device_profile_path": "/nonexistent.yaml"}, "not a file"),
        ],
    )
    def test_wrong_profile(self, settings: dict[str, Any], message: str) -> None:
        with pytest.raises(ValidationError, match=message):
            ModbusSettings.model_validate(settings)
