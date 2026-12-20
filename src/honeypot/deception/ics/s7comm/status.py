"""What a controller says about itself: system status lists, blocks and the clock."""

import secrets
import struct
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from honeypot.deception.ics.profile import S7Device
from honeypot.deception.ics.s7comm.codec import BLOCK_CODES, Block, Error

BLOCK_HEADER_BYTES = 36
BLOCK_FOOTER_BYTES = 36
_CODE = b"\x65\x00"
"""The machine code of an empty code block: only the instruction that ends it."""
_BLOCK_KINDS = {"OB": 8, "DB": 10, "SDB": 11, "FC": 12, "SFC": 13, "FB": 14, "SFB": 15}
_LANGUAGE_STL = 1
_LANGUAGE_DB = 5
_ORDER_NUMBER_BYTES = 20


class StatusError(Exception):
    """The controller does not have the requested information."""

    def __init__(self, code: Error) -> None:
        super().__init__(code.name)
        self.code = code


def random_serial_number() -> str:
    letters = "ABCDEFGHJKLMNPRSTUVWX"
    digits = f"{secrets.randbelow(10**8):08d}"
    return f"S C-{secrets.choice(letters)}{secrets.randbelow(10)}U{digits}"


def bcd(value: int) -> int:
    return value // 10 << 4 | value % 10


def from_bcd(value: int) -> int:
    if value >> 4 > 9 or value & 15 > 9:
        raise ValueError("not a decimal digit")
    return (value >> 4) * 10 + (value & 15)


def encode_time(moment: datetime) -> bytes:
    """The eight bytes of a DATE_AND_TIME value. Its weekdays count from Sunday as 1."""
    milliseconds = moment.microsecond // 1000
    fields = (
        moment.year % 100, moment.month, moment.day, moment.hour, moment.minute, moment.second,
        milliseconds // 10,
    )  # fmt: skip
    weekday = moment.isoweekday() % 7 + 1
    return bytes(map(bcd, fields)) + bytes([milliseconds % 10 << 4 | weekday])


def decode_time(data: bytes) -> datetime:
    """Read a DATE_AND_TIME value. Raises ``ValueError`` if it is not one."""
    if len(data) != 8:
        raise ValueError("wrong length")
    year, month, day, hour, minute, second, hundredths = map(from_bcd, data[:7])
    if data[7] >> 4 > 9:
        raise ValueError("not a decimal digit")
    return datetime(
        year + (2000 if year < 90 else 1900),
        month,
        day,
        hour,
        minute,
        second,
        (hundredths * 10 + (data[7] >> 4)) * 1000,
        tzinfo=UTC,
    )


def _text(value: str, size: int) -> bytes:
    return value.encode("ascii")[:size].ljust(size, b"\0")


@dataclass(frozen=True)
class Situation:
    """What the status lists depend on besides the device."""

    running: bool
    since: datetime
    """When the controller went into its operating state."""


class StatusLists:
    """Answers reads of system status lists, called SZL by the vendor."""

    def __init__(self, device: S7Device, serial_number: str, *, protected: bool) -> None:
        self._device = device
        self._serial_number = serial_number
        self._memory_card = f"MMC {secrets.token_hex(4).upper()}"
        self._protected = protected
        self._lists: dict[int, Callable[[int, Situation], list[bytes]]] = {
            0x0000: self._available,
            0x0011: self._module,
            0x0111: self._module,
            0x001C: self._components,
            0x011C: self._components,
            0x0131: self._communication,
            0x0132: self._protection,
            0x0232: self._protection,
            0x0424: self._operating_state,
        }

    def read(self, number: int, index: int, situation: Situation) -> bytes:
        """One list, with its header. Raises :class:`StatusError` for an unknown one."""
        reader = self._lists.get(number)
        if reader is None:
            raise StatusError(Error.INFORMATION_NOT_AVAILABLE)
        records = reader(index, situation)
        if number in (0x0111, 0x011C):
            records = [record for record in records if record[:2] == struct.pack(">H", index)]
        if not records:
            raise StatusError(Error.INDEX_NOT_AVAILABLE)
        header = struct.pack(">HHHH", number, index, len(records[0]), len(records))
        return header + b"".join(records)

    def _available(self, _index: int, _: Situation) -> list[bytes]:
        return [struct.pack(">H", number) for number in self._lists]

    def _module(self, _index: int, _: Situation) -> list[bytes]:
        device = self._device
        order = device.order_number.encode().ljust(_ORDER_NUMBER_BYTES)
        major, minor, patch = device.firmware
        boot = b"Boot Loader".ljust(_ORDER_NUMBER_BYTES)
        version = b"V" + bytes([major, minor, patch])
        return [
            struct.pack(">H20sHHH", 1, order, 0x00C0, device.hardware_version, 1),
            struct.pack(">H20sHHH", 6, order, 0x00C0, device.hardware_version, 1),
            struct.pack(">H20sH4s", 7, order, 0x00C0, version),
            struct.pack(">H20sH4s", 0x81, boot, 0, b"A" + bytes([major, minor, patch])),
        ]

    def _components(self, _index: int, _: Situation) -> list[bytes]:
        device = self._device
        names = {
            1: device.system_name,
            2: device.module_name,
            3: device.plant,
            4: "Original Siemens Equipment",
            5: self._serial_number,
            7: device.module_type,
            8: self._memory_card,
        }
        return [struct.pack(">H", index) + _text(name, 32) for index, name in names.items()]

    def _communication(self, index: int, _: Situation) -> list[bytes]:
        if index != 1:
            return []
        record = struct.pack(">HHHII", 1, self._device.pdu_size, 16, 12_000_000, 12_000_000)
        return [record.ljust(40, b"\0")]

    def _protection(self, index: int, _: Situation) -> list[bytes]:
        if index != 4:
            return []
        level = 3 if self._protected else 0
        # The levels set by the switch, by the configuration and in effect, then the
        # position of the mode switch: 1 for RUN.
        return [struct.pack(">HHHHH", 4, 1, level, max(level, 1), 1).ljust(40, b"\0")]

    def _operating_state(self, _index: int, situation: Situation) -> list[bytes]:
        # The event that led to the state, then the state before and the state now.
        event, state = (0x4302, 0x58) if situation.running else (0x4304, 0x84)
        return [struct.pack(">HBB8s8s", event, 0xFF, state, b"", encode_time(situation.since))]


class Blocks:
    """The program of the controller as lists, information and contents of blocks."""

    def __init__(self, device: S7Device) -> None:
        self.original: dict[Block, int] = {}
        """Every block, with the size of its data or code."""
        for number, size in device.data_blocks.items():
            self.original[Block("DB", number)] = size
        for kind, numbers in device.code_blocks.items():
            self.original.update({Block(kind, number): len(_CODE) for number in numbers})
        # The program was loaded a while ago.
        age = timedelta(days=200 + secrets.randbelow(400))
        epoch = datetime(1984, 1, 1, tzinfo=UTC)
        self._changed = struct.pack(
            ">IH", secrets.randbelow(86_400_000), (datetime.now(UTC) - age - epoch).days
        )

    def count(self, blocks: dict[Block, int]) -> bytes:
        data = b""
        for kind, code in BLOCK_CODES.items():
            number = sum(block.type == kind for block in blocks)
            data += b"0" + code.encode() + struct.pack(">H", number)
        return data

    def numbers(self, kind: str, blocks: dict[Block, int]) -> bytes:
        chosen = sorted(block.number for block in blocks if block.type == kind)
        return b"".join(
            struct.pack(">HBB", number, 0x22, self._language(kind)) for number in chosen
        )

    @staticmethod
    def _language(kind: str) -> int:
        return _LANGUAGE_DB if kind == "DB" else _LANGUAGE_STL

    def information(self, block: Block, size: int) -> bytes:
        data = bytearray(78)
        data[0:2] = b"0" + BLOCK_CODES[block.type].encode()
        struct.pack_into(">HH", data, 2, 0x004A, 0x0022)
        data[6:8] = b"pp"
        data[8:12] = bytes([1, 1, self._language(block.type), _BLOCK_KINDS[block.type]])
        struct.pack_into(">HI", data, 12, block.number, self.load_size(size))
        data[22:28] = data[28:34] = self._changed
        struct.pack_into(">H", data, 40, size)
        data[66] = 0x01
        return bytes(data)

    @staticmethod
    def load_size(size: int) -> int:
        return BLOCK_HEADER_BYTES + size + BLOCK_FOOTER_BYTES

    def contents(self, block: Block, code: bytes | None) -> bytes:
        """The block as it is copied from the controller."""
        code = _CODE if code is None else code
        header = struct.pack(
            ">2sBBBBHII6s6sHHHH",
            b"pp",
            1,
            1,
            self._language(block.type),
            _BLOCK_KINDS[block.type],
            block.number,
            self.load_size(len(code)),
            0,
            self._changed,
            self._changed,
            0,
            0,
            0,
            len(code),
        )
        return header + code + bytes(24) + b"\x01" + bytes(BLOCK_FOOTER_BYTES - 25)
