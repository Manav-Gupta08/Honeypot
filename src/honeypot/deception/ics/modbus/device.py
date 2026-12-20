"""The controller: its tables, the functions it supports and what each request does."""

import struct
from collections.abc import Callable, Hashable
from copy import deepcopy
from dataclasses import dataclass, field

from honeypot.deception.ics.common import describe_points
from honeypot.deception.ics.modbus.codec import (
    MAX_PDU_BYTES,
    Exception_,
    Function,
    ModbusError,
    fields,
    pack_bits,
    unpack_bits,
)
from honeypot.deception.ics.process import Memory, MemoryState, Process, Slot
from honeypot.deception.ics.profile import DeviceProfile, ModbusDevice
from honeypot.deception.iot.common import Enumeration, Finding

MAX_READ_BITS = 2000
MAX_READ_REGISTERS = 125
MAX_WRITE_BITS = 1968
MAX_WRITE_REGISTERS = 123
MAX_EXCHANGE_REGISTERS = 121
_COIL_ON = 0xFF00
_READ_DEVICE_IDENTIFICATION = 14
_TABLE_NAMES = {
    "coil": "coil",
    "discrete": "discrete input",
    "input": "input register",
    "holding": "holding register",
}


class Diagnostic:
    """Subfunctions of the diagnostics function."""

    ECHO = 0
    RESTART = 1
    LISTEN_ONLY = 4
    CLEAR_COUNTERS = 10
    MESSAGES = 11
    ERRORS = 12
    EXCEPTIONS = 13
    SERVER_MESSAGES = 14
    NO_RESPONSE = 15


@dataclass
class DeviceState:
    """What one source address did to the controller."""

    memory: MemoryState = field(default_factory=MemoryState)
    listen_only: bool = False
    messages: int = 0
    exceptions: int = 0


@dataclass
class Request:
    """A request as it is worked on: the text to record and what was recognised."""

    unit: int
    function: int
    data: bytes
    arguments: str = ""
    """The arguments as text. Set as soon as they are known, even if the request fails."""
    tag: str = "ics:read"
    finding: Finding | None = None
    enumeration: Enumeration | None = None


class Controller:
    """Answers requests. Everything that changes is kept in the caller's state."""

    def __init__(self, profile: DeviceProfile) -> None:
        if profile.modbus is None:  # pragma: no cover - the settings check this
            raise ValueError("the profile has no modbus section")
        self.device: ModbusDevice = profile.modbus
        slots: dict[Hashable, list[Slot]] = {}
        for point in profile.points:
            address = point.modbus
            if address is not None:
                # A coil takes one byte of the image and a register two.
                width = 1 if address.encoding == "bool" else 2
                slots.setdefault(address.table, []).append(
                    Slot(point, address.address * width, address.encoding, scale=address.scale)
                )
        sizes: dict[Hashable, int] = {
            table: self.device.size(table) * (1 if table in ("coil", "discrete") else 2)
            for table in _TABLE_NAMES
        }
        self.memory = Memory(Process(profile.points), sizes, slots)
        self._handlers: dict[int, Callable[[Request, DeviceState], bytes | None]] = {
            Function.READ_COILS: self._read_bits,
            Function.READ_DISCRETE_INPUTS: self._read_bits,
            Function.READ_HOLDING_REGISTERS: self._read_registers,
            Function.READ_INPUT_REGISTERS: self._read_registers,
            Function.WRITE_SINGLE_COIL: self._write_coil,
            Function.WRITE_SINGLE_REGISTER: self._write_register,
            Function.DIAGNOSTICS: self._diagnostics,
            Function.WRITE_MULTIPLE_COILS: self._write_coils,
            Function.WRITE_MULTIPLE_REGISTERS: self._write_registers,
            Function.REPORT_SERVER_ID: self._report_server_id,
            Function.MASK_WRITE_REGISTER: self._mask_write,
            Function.READ_WRITE_MULTIPLE_REGISTERS: self._exchange,
            Function.ENCAPSULATED_INTERFACE: self._encapsulated,
            Function.UMAS: self._umas,
        }

    def handle(self, request: Request, state: DeviceState) -> bytes | None:
        """The answer to a request, or ``None`` if the controller stays silent."""
        silent = state.listen_only
        if silent and not (
            request.function == Function.DIAGNOSTICS and request.data[:2] == b"\0\x01"
        ):
            # In this mode the controller neither answers nor acts. The request is worked
            # on with a copy, only to describe it.
            state = deepcopy(state)
        state.messages = state.messages + 1 & 0xFFFF
        code = request.function
        try:
            # Units 0 and 255 address the TCP device itself.
            if request.unit not in (0, 255, *self.device.unit_ids):
                raise ModbusError(Exception_.GATEWAY_TARGET_FAILED)
            handler = self._handlers.get(request.function)
            if handler is None:
                raise ModbusError(Exception_.ILLEGAL_FUNCTION)
            answer = handler(request, state)
        except ModbusError as error:
            state.exceptions = state.exceptions + 1 & 0xFFFF
            answer = bytes([error.code])
            code |= 0x80
        return None if silent or answer is None else bytes([code]) + answer

    # Reading

    def _range(self, table: str, address: int, count: int, most: int) -> None:
        if not 1 <= count <= most:
            raise ModbusError(Exception_.ILLEGAL_DATA_VALUE)
        if address + count > self.device.size(table):
            raise ModbusError(Exception_.ILLEGAL_DATA_ADDRESS)

    def _read_bits(self, request: Request, state: DeviceState) -> bytes:
        table = "coil" if request.function == Function.READ_COILS else "discrete"
        address, count = fields(request.data, ">HH")
        request.arguments = f"address={address} quantity={count}"
        self._range(table, address, count, MAX_READ_BITS)
        packed = pack_bits(self.memory.read(table, state.memory)[address : address + count])
        return bytes([len(packed)]) + packed

    def _read_registers(self, request: Request, state: DeviceState) -> bytes:
        table = "holding" if request.function == Function.READ_HOLDING_REGISTERS else "input"
        address, count = fields(request.data, ">HH")
        request.arguments = f"address={address} quantity={count}"
        self._range(table, address, count, MAX_READ_REGISTERS)
        return bytes([count * 2]) + self._registers(table, address, count, state)

    def _registers(self, table: str, address: int, count: int, state: DeviceState) -> bytes:
        return bytes(self.memory.read(table, state.memory)[address * 2 : (address + count) * 2])

    # Writing

    def _store(
        self, request: Request, state: DeviceState, table: str, address: int, data: bytes
    ) -> None:
        width = 1 if table == "coil" else 2
        points = self.memory.points(table, address * width, len(data))
        listed = ",".join(
            str(int.from_bytes(data[index : index + width], "big"))
            for index in range(0, len(data), width)
        )
        evidence = f"{_TABLE_NAMES[table]} {address} = {listed}"
        if points:
            evidence = f"{describe_points(points)}: {evidence}"
        request.finding = Finding(
            "modbus-write",
            "process_control",
            "Wrote to the memory of the controller, which controls the process",
            "medium",
            evidence,
        )
        self.memory.write(table, address * width, data, state.memory)

    def _write_coil(self, request: Request, state: DeviceState) -> bytes:
        request.tag = "ics:write"
        address, value = fields(request.data, ">HH")
        request.arguments = f"address={address} value={value:#06x}"
        if value not in (0, _COIL_ON):
            raise ModbusError(Exception_.ILLEGAL_DATA_VALUE)
        self._range("coil", address, 1, 1)
        self._store(request, state, "coil", address, bytes([value == _COIL_ON]))
        return request.data

    def _write_register(self, request: Request, state: DeviceState) -> bytes:
        request.tag = "ics:write"
        address, value = fields(request.data, ">HH")
        request.arguments = f"address={address} value={value}"
        self._range("holding", address, 1, 1)
        self._store(request, state, "holding", address, request.data[2:])
        return request.data

    def _write_coils(self, request: Request, state: DeviceState) -> bytes:
        request.tag = "ics:write"
        address, count, size = fields(request.data[:5], ">HHB")
        data = request.data[5:]
        request.arguments = f"address={address} quantity={count} data={data.hex()}"
        if not 1 <= count <= MAX_WRITE_BITS or not size == len(data) == (count + 7) // 8:
            raise ModbusError(Exception_.ILLEGAL_DATA_VALUE)
        self._range("coil", address, count, MAX_WRITE_BITS)
        self._store(request, state, "coil", address, unpack_bits(data, count))
        return request.data[:4]

    def _write_registers(self, request: Request, state: DeviceState) -> bytes:
        request.tag = "ics:write"
        address, count, size = fields(request.data[:5], ">HHB")
        data = request.data[5:]
        request.arguments = f"address={address} quantity={count} data={data.hex()}"
        if not 1 <= count <= MAX_WRITE_REGISTERS or not size == len(data) == count * 2:
            raise ModbusError(Exception_.ILLEGAL_DATA_VALUE)
        self._range("holding", address, count, MAX_WRITE_REGISTERS)
        self._store(request, state, "holding", address, data)
        return request.data[:4]

    def _mask_write(self, request: Request, state: DeviceState) -> bytes:
        request.tag = "ics:write"
        address, keep, add = fields(request.data, ">HHH")
        request.arguments = f"address={address} and={keep:#06x} or={add:#06x}"
        self._range("holding", address, 1, 1)
        current = int.from_bytes(self._registers("holding", address, 1, state), "big")
        value = current & keep | add & ~keep
        self._store(request, state, "holding", address, struct.pack(">H", value & 0xFFFF))
        return request.data

    def _exchange(self, request: Request, state: DeviceState) -> bytes:
        request.tag = "ics:write"
        read, wanted, address, count, size = fields(request.data[:9], ">HHHHB")
        data = request.data[9:]
        request.arguments = (
            f"address={read} quantity={wanted} write_address={address} "
            f"write_quantity={count} data={data.hex()}"
        )
        if not size == len(data) == count * 2:
            raise ModbusError(Exception_.ILLEGAL_DATA_VALUE)
        self._range("holding", read, wanted, MAX_READ_REGISTERS)
        self._range("holding", address, count, MAX_EXCHANGE_REGISTERS)
        self._store(request, state, "holding", address, data)
        return bytes([wanted * 2]) + self._registers("holding", read, wanted, state)

    # Device

    def _diagnostics(self, request: Request, state: DeviceState) -> bytes | None:
        request.tag = "ics:control"
        if len(request.data) < 4:
            raise ModbusError(Exception_.ILLEGAL_DATA_VALUE)
        code, value = struct.unpack(">HH", request.data[:4])
        request.arguments = f"subfunction={code} data={request.data[2:].hex()}"
        if code == Diagnostic.ECHO:
            return request.data
        if len(request.data) != 4 or (value and not (code == 1 and value == _COIL_ON)):
            raise ModbusError(Exception_.ILLEGAL_DATA_VALUE)
        counters = {
            Diagnostic.MESSAGES: state.messages,
            Diagnostic.ERRORS: 0,
            Diagnostic.EXCEPTIONS: state.exceptions,
            Diagnostic.SERVER_MESSAGES: state.messages,
            Diagnostic.NO_RESPONSE: 0,
        }
        if code in counters:
            return struct.pack(">HH", code, counters[code])
        if code == Diagnostic.CLEAR_COUNTERS:
            state.messages = state.exceptions = 0
            return request.data
        if code == Diagnostic.RESTART:
            request.finding = Finding(
                "modbus-restart",
                "device_control",
                "Restarted the communication of the controller",
                "medium",
                request.data.hex(),
            )
            state.listen_only = False
            state.messages = state.exceptions = 0
            return request.data
        if code == Diagnostic.LISTEN_ONLY:
            request.finding = Finding(
                "modbus-listen-only",
                "denial_of_service",
                "Told the controller to stop answering (force listen only mode)",
                "high",
                request.data.hex(),
            )
            state.listen_only = True
            return None
        raise ModbusError(Exception_.ILLEGAL_FUNCTION)

    def _identify(self, request: Request) -> None:
        request.tag = "ics:identify"
        request.enumeration = Enumeration(
            "modbus-identification",
            "device_information",
            "Asked the controller for its maker, model and version",
        )

    def _report_server_id(self, request: Request, _: DeviceState) -> bytes:
        self._identify(request)
        if not self.device.vendor_name:
            raise ModbusError(Exception_.ILLEGAL_FUNCTION)
        if request.data:
            raise ModbusError(Exception_.ILLEGAL_DATA_VALUE)
        device = self.device
        name = f"{device.vendor_name} {device.product_code} {device.revision}".encode()
        data = bytes([device.unit_ids[0], 0xFF]) + name
        return bytes([len(data)]) + data

    def _encapsulated(self, request: Request, _: DeviceState) -> bytes:
        if request.data[:1] != bytes([_READ_DEVICE_IDENTIFICATION]):
            raise ModbusError(Exception_.ILLEGAL_FUNCTION)
        self._identify(request)
        _kind, access, first = fields(request.data, ">BBB")
        request.arguments = f"READ DEVICE IDENTIFICATION access={access} object={first}"
        if not self.device.vendor_name:
            raise ModbusError(Exception_.ILLEGAL_FUNCTION)
        device = self.device
        names = (
            device.vendor_name,
            device.product_code,
            device.revision,
            device.vendor_url,
            device.product_name,
            device.model_name,
            device.application_name,
        )
        objects = {index: name.encode() for index, name in enumerate(names) if name or index < 3}
        if access == 4:
            if first not in objects:
                raise ModbusError(Exception_.ILLEGAL_DATA_ADDRESS)
            chosen = {first: objects[first]}
        elif access in (1, 2, 3):
            last = 2 if access == 1 else 6
            start = first if first in objects and first <= last else 0
            chosen = {key: value for key, value in objects.items() if start <= key <= last}
        else:
            raise ModbusError(Exception_.ILLEGAL_DATA_VALUE)
        level = 0x82 if max(objects) > 2 else 0x81
        body = bytearray()
        count = follow = 0
        for key, value in chosen.items():
            if len(body) + len(value) + 2 > MAX_PDU_BYTES - 7:
                follow = key
                break
            body += bytes([key, len(value)]) + value
            count += 1
        more = 0xFF if follow else 0
        return bytes([_READ_DEVICE_IDENTIFICATION, access, level, more, follow, count]) + body

    def _umas(self, request: Request, _: DeviceState) -> bytes:
        request.tag = "ics:control"
        request.arguments = f"data={request.data.hex()}"
        request.finding = Finding(
            "modbus-umas",
            "controller_programming",
            "Used UMAS, the protocol that programs Schneider Electric controllers",
            "high",
            request.data.hex(),
        )
        raise ModbusError(Exception_.ILLEGAL_FUNCTION)
