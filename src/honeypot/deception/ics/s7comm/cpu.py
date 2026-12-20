"""The controller: what it does with each request and what is recognised in it."""

import struct
from collections.abc import Hashable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from honeypot.deception.ics.common import describe_points
from honeypot.deception.ics.process import Memory, MemoryState, Process, Slot
from honeypot.deception.ics.profile import S7_AREA_BYTES, DeviceProfile, S7Device
from honeypot.deception.ics.s7comm.codec import (
    BLOCK_TYPES,
    Block,
    DataType,
    Error,
    Function,
    Group,
    Item,
    ItemCode,
    Kind,
    Message,
    S7FrameError,
    UserdataHeader,
    decode_password,
    encode_items,
    encode_userdata,
    find_blocks,
    parse_items,
    parse_service,
    parse_userdata,
    parse_values,
)
from honeypot.deception.ics.s7comm.settings import S7commSettings
from honeypot.deception.ics.s7comm.status import (
    Blocks,
    Situation,
    StatusError,
    StatusLists,
    decode_time,
    encode_time,
    random_serial_number,
)
from honeypot.deception.iot.common import Enumeration, Finding

MAX_JOBS = 8
MIN_PDU_BYTES = 112
MAX_CHANGED_BLOCKS = 256
_TIMER_BYTES = 512


class RequestError(Exception):
    """A request the controller answers with an error."""

    def __init__(self, code: Error) -> None:
        super().__init__(code.name)
        self.code = code


@dataclass
class ControllerState:
    """What one source address did to the controller."""

    memory: MemoryState = field(default_factory=MemoryState)
    since: datetime | None = None
    """When the controller was last started or stopped."""
    clock_offset: timedelta = timedelta()
    blocks: dict[Block, int | None] = field(default_factory=dict)
    """Blocks that were loaded, with their size, or deleted."""


@dataclass
class ConnectionState:
    """What belongs to one connection."""

    pdu_size: int
    unlocked: bool = False
    pending: bytes = b""
    """The rest of a list that did not fit one message."""
    pending_unit: int = 0
    units: int = 0
    sequence: int = 0
    upload: bytes | None = None
    """The rest of a block that is being copied from the controller."""


@dataclass
class Request:
    """A request as it is worked on: what to record and what was recognised."""

    command: str
    tag: str = "ics:read"
    finding: Finding | None = None
    enumeration: Enumeration | None = None
    password: tuple[str, bool] | None = None
    """A password that was sent and whether it was right."""
    download: Block | None = None
    """A block the client is about to send."""


@dataclass
class Outcome:
    request: Request
    answer: Message


class CPU:
    """Answers requests. Everything that changes is kept in the caller's states."""

    def __init__(self, profile: DeviceProfile, settings: S7commSettings) -> None:
        if profile.s7 is None:  # pragma: no cover - the settings check this
            raise ValueError("the profile has no s7 section")
        self.device: S7Device = profile.s7
        self._password = settings.password
        self._lists = StatusLists(
            self.device,
            settings.serial_number or random_serial_number(),
            protected=settings.password is not None,
        )
        self._blocks = Blocks(self.device)
        self._started = datetime.now(UTC) - timedelta(days=40)
        slots: dict[Hashable, list[Slot]] = {}
        for point in profile.points:
            address = point.s7
            if address is not None:
                slots.setdefault(address.area, []).append(
                    Slot(point, address.offset, address.encoding, address.bit)
                )
        sizes: dict[Hashable, int] = dict.fromkeys(("I", "Q", "M"), S7_AREA_BYTES)
        sizes.update(dict.fromkeys(("T", "C"), _TIMER_BYTES))
        sizes.update({f"DB{number}": size for number, size in self.device.data_blocks.items()})
        self.memory = Memory(Process(profile.points), sizes, slots)

    def handle(
        self, message: Message, connection: ConnectionState, state: ControllerState
    ) -> Outcome:
        """Work on a request. Raises :class:`S7FrameError` if it is malformed."""
        if message.kind == Kind.USERDATA:
            return self._userdata(message, connection, state)
        if message.kind != Kind.JOB or not message.parameters:
            raise S7FrameError(f"unexpected message of type {message.kind}")
        function = message.parameters[0]
        try:
            name = Function(function).name.replace("_", " ")
        except ValueError:
            name = f"FUNCTION {function:#04x}"
        request = Request(name)
        try:
            parameters, data = self._job(function, message, request, connection, state)
        except RequestError as error:
            answer = Message(Kind.ACK, message.reference, b"", error=error.code)
        else:
            answer = Message(Kind.ACK_DATA, message.reference, parameters, data)
        return Outcome(request, answer)

    def _job(
        self,
        function: int,
        message: Message,
        request: Request,
        connection: ConnectionState,
        state: ControllerState,
    ) -> tuple[bytes, bytes]:
        parameters = message.parameters
        done = bytes([function])
        match function:
            case Function.SETUP_COMMUNICATION:
                return self._setup(parameters, request, connection), b""
            case Function.READ_VAR:
                return self._read(parameters, request, connection, state)
            case Function.WRITE_VAR:
                return self._write(message, request, state)
            case Function.PLC_STOP | Function.PI_SERVICE:
                self._service(parameters, request, connection, state)
                return done, b""
            case Function.REQUEST_DOWNLOAD:
                self._request_download(parameters, request, connection, state)
                return done, b""
            case Function.START_UPLOAD:
                return self._start_upload(parameters, request, connection, state), b""
            case Function.UPLOAD:
                return self._upload(request, connection)
            case Function.END_UPLOAD:
                request.tag = "ics:program"
                connection.upload = None
                return done, b""
        raise RequestError(Error.NOT_AVAILABLE)

    def _setup(self, parameters: bytes, request: Request, connection: ConnectionState) -> bytes:
        if len(parameters) != 8:
            raise S7FrameError("setup request of the wrong length")
        _, _, calling, called, size = struct.unpack(">BBHHH", parameters)
        request.tag = "ics:connect"
        request.command += f" pdu={size}"
        connection.pdu_size = max(MIN_PDU_BYTES, min(size, self.device.pdu_size))
        jobs = [max(1, min(number, MAX_JOBS)) for number in (calling, called)]
        return struct.pack(">BBHHH", parameters[0], 0, *jobs, connection.pdu_size)

    # Variables

    def _locate(self, item: Item) -> int:
        """Whether an address can be used, as the result code of the item."""
        if not item.area:
            return ItemCode.TYPE
        if item.area not in self.memory.sizes:
            return ItemCode.MISSING
        if item.count < 1 or (item.is_bit and item.count != 1) or (item.bit and not item.is_bit):
            return ItemCode.TYPE if item.is_bit else ItemCode.ADDRESS
        if item.offset + item.size > self.memory.sizes[item.area]:
            return ItemCode.ADDRESS
        return ItemCode.OK

    def _read(
        self,
        parameters: bytes,
        request: Request,
        connection: ConnectionState,
        state: ControllerState,
    ) -> tuple[bytes, bytes]:
        items = parse_items(parameters)
        request.command = f"READ VAR {', '.join(map(str, items))}"
        usable = [item for item in items if self._locate(item) == ItemCode.OK]
        # An answer that does not fit is refused before it is put together.
        size = 0
        for item in items:
            size += size % 2 + 4 + (item.size if item in usable else 0)
        if size + 14 > connection.pdu_size:
            raise RequestError(Error.WRONG_PDU_SIZE)
        images = {
            area: self.memory.read(area, state.memory) for area in {item.area for item in usable}
        }
        results: list[tuple[int, DataType | None, bytes]] = []
        for item in items:
            code = self._locate(item)
            if code != ItemCode.OK:
                results.append((code, None, b""))
                continue
            image = images[item.area]
            value = bytes(image[item.offset : item.offset + item.size])
            if item.is_bit:
                value = bytes([value[0] >> item.bit & 1])
            results.append((code, item.type, value))
        return parameters[:2], encode_items(results)

    def _write(
        self, message: Message, request: Request, state: ControllerState
    ) -> tuple[bytes, bytes]:
        request.tag = "ics:write"
        items = parse_items(message.parameters)
        values = parse_values(message.data, len(items))
        described = [f"{item} = {value.hex()}" for item, value in zip(items, values, strict=True)]
        request.command = f"WRITE VAR {', '.join(described)}"
        codes = bytearray()
        points = []
        for item, value in zip(items, values, strict=True):
            code = self._locate(item)
            if code == ItemCode.OK and len(value) != item.size:
                code = ItemCode.TYPE
            codes.append(code)
            if code != ItemCode.OK:
                continue
            points += self.memory.points(
                item.area, item.offset, item.size, item.bit if item.is_bit else None
            )
            if item.is_bit:
                byte = self.memory.read(item.area, state.memory)[item.offset]
                mask = 1 << item.bit
                value = bytes([byte & ~mask | (mask if value[0] & 1 else 0)])
            self.memory.write(item.area, item.offset, value, state.memory)
        if ItemCode.OK in codes:
            evidence = ", ".join(described)
            if points:
                evidence = f"{describe_points(points)}: {evidence}"
            request.finding = Finding(
                "s7-write",
                "process_control",
                "Wrote to the memory of the controller, which controls the process",
                "medium",
                evidence,
            )
        return message.parameters[:2], bytes(codes)

    # Program

    def blocks(self, state: ControllerState) -> dict[Block, int]:
        """The blocks one source address sees, with their sizes."""
        current: dict[Block, int | None] = {**self._blocks.original, **state.blocks}
        return {block: size for block, size in current.items() if size is not None}

    def _change_block(self, block: Block, size: int | None, state: ControllerState) -> None:
        if block in state.blocks or len(state.blocks) < MAX_CHANGED_BLOCKS:
            state.blocks[block] = size

    def _check_access(self, connection: ConnectionState) -> None:
        if self._password is not None and not connection.unlocked:
            raise RequestError(Error.PROTECTED)

    def _service(
        self,
        parameters: bytes,
        request: Request,
        connection: ConnectionState,
        state: ControllerState,
    ) -> None:
        request.tag = "ics:control"
        service = parse_service(parameters)
        blocks = find_blocks(service.argument)
        argument = " ".join(map(str, blocks)) or service.argument.decode("latin-1").strip()
        request.command += f" {service.name} {argument}".rstrip()
        known = {
            "P_PROGRAM": ("s7-start", "device_control", "Started the controller", "medium"),
            "_INSE": (
                "s7-block-activate",
                "controller_programming",
                "Made a downloaded block part of the running program",
                "high",
            ),
            "_DELE": (
                "s7-block-delete",
                "controller_programming",
                "Deleted a block of the controller's program",
                "high",
            ),
            "_GARB": ("s7-compress", "device_control", "Compressed the memory", "low"),
            "_MODU": (
                "s7-copy-to-rom",
                "controller_programming",
                "Saved the program permanently",
                "medium",
            ),
        }
        stop = parameters[0] == Function.PLC_STOP
        if stop:
            rule = ("s7-stop", "denial_of_service", "Stopped the controller", "high")
        elif service.name in known:
            rule = known[service.name]
        else:
            raise RequestError(Error.NOT_AVAILABLE)
        rule_id, category, description, confidence = rule
        request.finding = Finding(
            rule_id,
            category,
            description,
            confidence,
            request.command,
        )
        self._check_access(connection)
        if stop or service.name == "P_PROGRAM":
            if state.memory.running == stop:
                state.memory.running = not stop
                state.since = datetime.now(UTC)
        elif service.name == "_DELE":
            existing = self.blocks(state)
            if not blocks or any(block not in existing for block in blocks):
                raise RequestError(Error.BLOCK_NOT_FOUND)
            for block in blocks:
                self._change_block(block, None, state)

    def _request_download(
        self,
        parameters: bytes,
        request: Request,
        connection: ConnectionState,
        state: ControllerState,
    ) -> None:
        request.tag = "ics:program"
        blocks = find_blocks(parameters)
        if len(blocks) != 1:
            raise RequestError(Error.NOT_AVAILABLE)
        request.command += f" {blocks[0]}"
        request.finding = Finding(
            "s7-block-download",
            "controller_programming",
            "Loaded a block into the controller, which changes its program",
            "high",
            request.command,
        )
        self._check_access(connection)
        request.download = blocks[0]

    def store_block(self, block: Block, size: int, state: ControllerState) -> None:
        """Remember a downloaded block, whose size includes its header."""
        self._change_block(block, max(0, size - 72), state)

    def _start_upload(
        self,
        parameters: bytes,
        request: Request,
        connection: ConnectionState,
        state: ControllerState,
    ) -> bytes:
        request.tag = "ics:program"
        blocks = find_blocks(parameters)
        if len(blocks) != 1:
            raise RequestError(Error.NOT_AVAILABLE)
        block = blocks[0]
        request.command += f" {block}"
        request.finding = Finding(
            "s7-block-upload",
            "data_exfiltration",
            "Copied a block of the controller's program",
            "high",
            request.command,
        )
        self._check_access(connection)
        # Blocks that were loaded by a client are not given back, and neither are the
        # blocks of the operating system.
        if block not in self._blocks.original or block in state.blocks or block.type[0] == "S":
            raise RequestError(Error.BLOCK_NOT_FOUND)
        code = None
        if block.type == "DB":
            code = bytes(self.memory.read(str(block), state.memory))
        connection.upload = self._blocks.contents(block, code)
        length = f"{len(connection.upload):07d}".encode()
        return bytes([parameters[0], 0, 1, 0, 0, 0, 0, 7, len(length)]) + length

    def _upload(self, request: Request, connection: ConnectionState) -> tuple[bytes, bytes]:
        request.tag = "ics:program"
        if connection.upload is None:
            raise RequestError(Error.NOT_AVAILABLE)
        size = connection.pdu_size - 18
        part, connection.upload = connection.upload[:size], connection.upload[size:]
        more = bool(connection.upload)
        return bytes([Function.UPLOAD, more]), struct.pack(">HH", len(part), 0x00FB) + part

    # Userdata

    def _userdata(
        self, message: Message, connection: ConnectionState, state: ControllerState
    ) -> Outcome:
        header = parse_userdata(message.parameters)
        request = Request(f"USERDATA group={header.group} subfunction={header.subfunction}")
        payload = b""
        error = 0
        if header.is_continuation:
            request.command += " CONTINUE"
            if not connection.pending:
                error = Error.NOT_AVAILABLE
        else:
            if message.data:
                if len(message.data) < 4:
                    raise S7FrameError("userdata request cut off")
                payload = message.data[4:]
            try:
                connection.pending = self._information(header, payload, request, connection, state)
            except (RequestError, StatusError) as exc:
                connection.pending = b""
                error = exc.code
            connection.units = connection.units % 255 + 1
            connection.pending_unit = connection.units
            connection.sequence = connection.sequence % 255 + 1
        size = connection.pdu_size - 26
        part, connection.pending = connection.pending[:size], connection.pending[size:]
        more = bool(connection.pending)
        unit = connection.pending_unit if more or header.is_continuation else 0
        parameters = encode_userdata(header, connection.sequence, unit, more=more, error=error)
        data = b"\xff\x09" + struct.pack(">H", len(part)) + part if part else b"\x0a\x00\x00\x00"
        answer = Message(Kind.USERDATA, message.reference, parameters, data)
        return Outcome(request, answer)

    def _information(
        self,
        header: UserdataHeader,
        payload: bytes,
        request: Request,
        connection: ConnectionState,
        state: ControllerState,
    ) -> bytes:
        match (header.group, header.subfunction):
            case (Group.CPU, 1):
                return self._status_list(payload, request, state)
            case (Group.BLOCKS, 1 | 2 | 3):
                return self._block_information(header.subfunction, payload, request, state)
            case (Group.TIME, 1 | 3):
                request.command = "READ CLOCK"
                moment = datetime.now(UTC) + state.clock_offset
                return bytes([0, 0x20 if moment.year >= 2000 else 0x19]) + encode_time(moment)
            case (Group.TIME, 2 | 4):
                self._set_clock(payload, request, state)
                return b""
            case (Group.SECURITY, 1):
                self._enter_password(payload, request, connection)
                return b""
            case (Group.SECURITY, 2):
                request.command = "CLEAR SESSION PASSWORD"
                request.tag = "ics:control"
                if self._password is None:
                    raise RequestError(Error.NO_PASSWORD_TO_CLEAR)
                connection.unlocked = False
                return b""
        raise RequestError(Error.NOT_AVAILABLE)

    def _status_list(self, payload: bytes, request: Request, state: ControllerState) -> bytes:
        if len(payload) != 4:
            raise S7FrameError("status list request of the wrong length")
        number, index = struct.unpack(">HH", payload)
        request.command = f"READ SZL id={number:#06x} index={index:#06x}"
        request.tag = "ics:identify"
        if number & 0xFF in (0x11, 0x1C):
            request.enumeration = Enumeration(
                "s7-identification",
                "device_information",
                "Asked the controller for its model, version, name or serial number",
            )
        elif number & 0xFF == 0x32:
            request.enumeration = Enumeration(
                "s7-protection", "device_information", "Asked how the controller is protected"
            )
        since = (state.since or self._started) + state.clock_offset
        return self._lists.read(number, index, Situation(state.memory.running, since))

    def _block_information(
        self, subfunction: int, payload: bytes, request: Request, state: ControllerState
    ) -> bytes:
        request.tag = "ics:identify"
        request.enumeration = Enumeration(
            "s7-block-list", "controller_program", "Listed the blocks of the controller's program"
        )
        blocks = self.blocks(state)
        if subfunction == 1:
            request.command = "LIST BLOCKS"
            return self._blocks.count(blocks)
        if subfunction == 2:
            kind = BLOCK_TYPES.get(payload[1:2].decode("latin-1"), "")
            request.command = f"LIST BLOCKS {kind or payload.hex()}"
            numbers = self._blocks.numbers(kind, blocks)
            if not numbers:
                raise RequestError(Error.NO_MORE_BLOCKS)
            return numbers
        named = find_blocks(payload)
        request.command = f"BLOCK INFO {' '.join(map(str, named)) or payload.hex()}"
        if len(named) != 1 or named[0] not in blocks:
            raise RequestError(Error.BLOCK_NOT_FOUND)
        return self._blocks.information(named[0], blocks[named[0]])

    def _set_clock(self, payload: bytes, request: Request, state: ControllerState) -> None:
        request.tag = "ics:control"
        request.command = f"SET CLOCK {payload.hex()}"
        try:
            moment = decode_time(payload[2:])
        except ValueError:
            raise RequestError(Error.NOT_AVAILABLE) from None
        request.command = f"SET CLOCK {moment:%Y-%m-%d %H:%M:%S}"
        request.finding = Finding(
            "s7-clock-set",
            "device_control",
            "Changed the clock of the controller",
            "medium",
            request.command,
        )
        state.clock_offset = moment - datetime.now(UTC)

    def _enter_password(
        self, payload: bytes, request: Request, connection: ConnectionState
    ) -> None:
        request.command = "SET SESSION PASSWORD"
        request.tag = "ics:control"
        if len(payload) != 8:
            raise S7FrameError("password of the wrong length")
        password = decode_password(payload)
        request.password = (password, password == self._password)
        if self._password is None:
            raise RequestError(Error.NO_PASSWORD_NEEDED)
        if password != self._password:
            raise RequestError(Error.WRONG_PASSWORD)
        connection.unlocked = True
