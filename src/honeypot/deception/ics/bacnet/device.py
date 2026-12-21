"""The device: the services it offers and what is recognised in each request."""

import time
from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import IntEnum

from honeypot.deception.ics.bacnet.codec import (
    Element,
    Kind,
    ObjectID,
    Parameters,
    Reject,
    RequestRejected,
    Tag,
    context,
    enumerated,
    group,
    number,
    object_id,
    parse_tags,
    text,
    unsigned,
)
from honeypot.deception.ics.bacnet.objects import (
    DEVICE,
    MAX_APDU_BYTES,
    PRIORITIES,
    DeviceState,
    Failure,
    ObjectError,
    Objects,
    Property,
    property_name,
)
from honeypot.deception.ics.common import describe_points
from honeypot.deception.ics.profile import Point
from honeypot.deception.iot.common import Enumeration, Finding

_APDU_SIZES = (50, 128, 206, 480, 1024, 1476)
_SEGMENTATION_NOT_SUPPORTED = 4
_IDENTITY = {
    Property.ALL,
    Property.APPLICATION_SOFTWARE_VERSION,
    Property.DESCRIPTION,
    Property.FIRMWARE_REVISION,
    Property.LOCATION,
    Property.MODEL_NAME,
    Property.OBJECT_NAME,
    Property.REQUIRED,
    Property.VENDOR_IDENTIFIER,
    Property.VENDOR_NAME,
}
MAX_LISTED = 20
"""Properties named in the text of one recorded request."""


class Confirmed(IntEnum):
    """Services that are answered."""

    ACKNOWLEDGE_ALARM = 0
    GET_ALARM_SUMMARY = 3
    SUBSCRIBE_COV = 5
    ATOMIC_READ_FILE = 6
    ATOMIC_WRITE_FILE = 7
    ADD_LIST_ELEMENT = 8
    REMOVE_LIST_ELEMENT = 9
    CREATE_OBJECT = 10
    DELETE_OBJECT = 11
    READ_PROPERTY = 12
    READ_PROPERTY_MULTIPLE = 14
    WRITE_PROPERTY = 15
    WRITE_PROPERTY_MULTIPLE = 16
    DEVICE_COMMUNICATION_CONTROL = 17
    PRIVATE_TRANSFER = 18
    TEXT_MESSAGE = 19
    REINITIALIZE_DEVICE = 20
    READ_RANGE = 26
    GET_EVENT_INFORMATION = 29


class Unconfirmed(IntEnum):
    """Services without an answer, except that who-is and who-has have one."""

    I_AM = 0
    I_HAVE = 1
    COV_NOTIFICATION = 2
    EVENT_NOTIFICATION = 3
    PRIVATE_TRANSFER = 4
    TEXT_MESSAGE = 5
    TIME_SYNCHRONIZATION = 6
    WHO_HAS = 7
    WHO_IS = 8
    UTC_TIME_SYNCHRONIZATION = 9


_RESTARTS = {0: "COLDSTART", 1: "WARMSTART"}
_STATES = _RESTARTS | {
    2: "START BACKUP",
    3: "END BACKUP",
    4: "START RESTORE",
    5: "END RESTORE",
    6: "ABORT RESTORE",
    7: "ACTIVATE CHANGES",
}
_COMMUNICATION = {0: "ENABLE", 1: "DISABLE", 2: "DISABLE INITIATION"}


class AnswerTooLong(Exception):
    """The answer does not fit one message."""


@dataclass
class Request:
    """A request as it is worked on: what to record and what was recognised."""

    command: str
    tag: str = "ics:read"
    finding: Finding | None = None
    enumerations: list[Enumeration] = field(default_factory=list)
    password: tuple[str, bool] | None = None
    """A password that was sent and whether it was right."""


@dataclass
class Outcome:
    request: Request
    answer: bytes | None = None
    abort: bytes | None = None
    """Sent instead of an answer that may not be sent because of its size."""


class Device:
    """Answers requests. Everything that changes is kept in the caller's state."""

    def __init__(self, objects: Objects, password: str | None = None) -> None:
        self.objects = objects
        self._password = password
        self._services: dict[int, Callable[[Parameters, Request, DeviceState, int], bytes]] = {
            Confirmed.READ_PROPERTY: self._read,
            Confirmed.READ_PROPERTY_MULTIPLE: self._read_multiple,
            Confirmed.WRITE_PROPERTY: self._write,
            Confirmed.WRITE_PROPERTY_MULTIPLE: self._write_multiple,
            Confirmed.DEVICE_COMMUNICATION_CONTROL: self._communication_control,
            Confirmed.REINITIALIZE_DEVICE: self._reinitialize,
        }

    def handle(self, apdu: bytes, state: DeviceState) -> Outcome | None:
        """Work on a request. ``None`` stands for a message that is not one."""
        if state.silent and state.silent_until is not None:
            state.silent = time.monotonic() < state.silent_until
        kind = apdu[0] >> 4
        if kind == Kind.UNCONFIRMED and len(apdu) >= 2:
            # While it is silent, the device neither answers nor acts. Requests are then
            # worked on with a copy, only to describe them.
            return self._unconfirmed(apdu[1], apdu[2:], deepcopy(state) if state.silent else state)
        if kind == Kind.CONFIRMED and len(apdu) >= 4:
            return self._confirmed(apdu, state)
        return None

    def _confirmed(self, apdu: bytes, state: DeviceState) -> Outcome:
        invoke = apdu[2]
        abort = bytes([Kind.ABORT << 4 | 1, invoke, _SEGMENTATION_NOT_SUPPORTED])
        if apdu[0] & 8:
            return Outcome(Request("SEGMENTED REQUEST"), abort)
        service = apdu[3]
        try:
            name = Confirmed(service).name.replace("_", " ")
        except ValueError:
            name = f"CONFIRMED SERVICE {service}"
        request = Request(name)
        largest = _APDU_SIZES[min(apdu[1] & 15, 5)]
        # A device told to be silent still accepts what can end that.
        silent = state.silent and service not in (
            Confirmed.DEVICE_COMMUNICATION_CONTROL,
            Confirmed.REINITIALIZE_DEVICE,
        )
        if silent:
            state = deepcopy(state)
        handler = self._services.get(service)
        try:
            if handler is None:
                self._refuse(service, apdu[4:], request)
                raise RequestRejected(Reject.UNRECOGNIZED_SERVICE)
            data = handler(Parameters(parse_tags(apdu[4:])), request, state, largest)
        except RequestRejected as exc:
            answer = bytes([Kind.REJECT << 4, invoke, exc.reason])
        except AnswerTooLong:
            answer = abort
        except WriteFailed as exc:
            answer = bytes([Kind.ERROR << 4, invoke, service]) + exc.encode()
        except ObjectError as exc:
            answer = bytes([Kind.ERROR << 4, invoke, service]) + exc.encode()
        else:
            head = Kind.COMPLEX_ACK if data else Kind.SIMPLE_ACK
            answer = bytes([head << 4, invoke, service]) + data
            if len(answer) > largest:
                answer = abort
        return Outcome(request, None if silent else answer, abort)

    @staticmethod
    def _refuse(service: int, data: bytes, request: Request) -> None:
        request.command += f" {data.hex()}".rstrip()
        if service in (Confirmed.ATOMIC_WRITE_FILE, Confirmed.ATOMIC_READ_FILE):
            write = service == Confirmed.ATOMIC_WRITE_FILE
            request.tag = "ics:program"
            request.finding = Finding(
                "bacnet-file-write" if write else "bacnet-file-read",
                "controller_programming" if write else "data_exfiltration",
                "Tried to write a file of the device, such as its program"
                if write
                else "Tried to copy a file of the device, such as its program",
                "medium",
                request.command,
            )

    # Finding devices and objects

    def _unconfirmed(self, service: int, data: bytes, state: DeviceState) -> Outcome:
        try:
            name = Unconfirmed(service).name.replace("_", " ")
        except ValueError:
            name = f"UNCONFIRMED SERVICE {service}"
        request = Request(name)
        answer = None
        try:
            parameters = parse_tags(data)
            if service == Unconfirmed.WHO_IS:
                answer = self._who_is(Parameters(parameters), request)
            elif service == Unconfirmed.WHO_HAS:
                answer = self._who_has(Parameters(parameters), request)
            else:
                described = " ".join(element.describe() for element in parameters)
                request.command += f" {described}".rstrip()
                if service in (
                    Unconfirmed.TIME_SYNCHRONIZATION,
                    Unconfirmed.UTC_TIME_SYNCHRONIZATION,
                ):
                    self._set_time(parameters, request, state)
        except RequestRejected:
            request.command = f"{name} {data.hex()}".rstrip()
        return Outcome(request, None if state.silent else answer)

    def _in_range(self, parameters: Parameters, request: Request) -> bool:
        low = parameters.number(0)
        high = parameters.number(1) if low is not None else None
        if low is None:
            return True
        if high is None:
            raise RequestRejected(Reject.MISSING_PARAMETER)
        request.command += f" {low}..{high}"
        return low <= self.objects.device_id.instance <= high

    def _who_is(self, parameters: Parameters, request: Request) -> bytes | None:
        request.tag = "ics:identify"
        request.enumerations.append(
            Enumeration("bacnet-who-is", "device_enumeration", "Searched for BACnet devices")
        )
        if not self._in_range(parameters, request):
            return None
        return (
            bytes([Kind.UNCONFIRMED << 4, Unconfirmed.I_AM])
            + object_id(self.objects.device_id)
            + unsigned(MAX_APDU_BYTES)
            + enumerated(3)
            + unsigned(self.objects.device.vendor_id)
        )

    def _who_has(self, parameters: Parameters, request: Request) -> bytes | None:
        request.tag = "ics:identify"
        matches = self._in_range(parameters, request)
        wanted = parameters.optional(2)
        if wanted is not None:
            target: ObjectID | None = ObjectID.decode(wanted.data)
            request.command += f" {target}"
            if target not in self.objects.ids:
                target = None
        else:
            name = parameters.required(3).text()
            request.command += f" {name!r}"
            target = self.objects.find(name)
        if target is None or not matches:
            return None
        return (
            bytes([Kind.UNCONFIRMED << 4, Unconfirmed.I_HAVE])
            + object_id(self.objects.device_id)
            + object_id(target)
            + text(self.objects.name(target))
        )

    @staticmethod
    def _set_time(parameters: list[Element], request: Request, state: DeviceState) -> None:
        request.tag = "ics:control"
        if [element.number for element in parameters] != [Tag.DATE, Tag.TIME]:
            return
        date, clock = (element.data for element in parameters)
        try:
            year, month, day, _ = date
            hour, minute, second, hundredths = clock
            moment = datetime(
                1900 + year, month, day, hour, minute, second, hundredths * 10_000, tzinfo=UTC
            )
        except ValueError:
            return
        request.command = request.command.split(" SYNCHRONIZATION")[0]
        request.command += f" SYNCHRONIZATION {moment:%Y-%m-%d %H:%M:%S}"
        request.finding = Finding(
            "bacnet-time-set",
            "device_control",
            "Changed the clock of the device",
            "medium",
            request.command,
        )
        state.clock_offset = moment - datetime.now(UTC)

    # Properties

    def _observe(self, target: ObjectID, wanted: int, request: Request) -> None:
        """Recognise reads that find out what the device is and has."""
        if target.type != DEVICE:
            return
        found = None
        if wanted == Property.OBJECT_LIST:
            found = Enumeration(
                "bacnet-object-list", "device_enumeration", "Listed the objects of the device"
            )
        elif wanted in _IDENTITY:
            found = Enumeration(
                "bacnet-identification",
                "device_information",
                "Asked the device for its maker, model, version or location",
            )
        if found is not None and found not in request.enumerations:
            request.enumerations.append(found)

    @staticmethod
    def _reference(target: ObjectID, wanted: int, index: int | None) -> str:
        suffix = "" if index is None else f"[{index}]"
        return f"{target} {property_name(wanted)}{suffix}"

    def _read(
        self, parameters: Parameters, request: Request, state: DeviceState, _largest: int
    ) -> bytes:
        target = parameters.object(0)
        wanted = parameters.required(1).unsigned()
        index = parameters.number(2)
        request.command += f" {self._reference(target, wanted, index)}"
        self._observe(target, wanted, request)
        target = self.objects.resolve(target)
        value = self.objects.read(target, wanted, index, state)
        answer = context(0, target.encode()) + context(1, number(wanted))
        if index is not None:
            answer += context(2, number(index))
        return answer + group(3, value)

    def _read_multiple(
        self, parameters: Parameters, request: Request, state: DeviceState, largest: int
    ) -> bytes:
        wanted: list[tuple[ObjectID, list[tuple[int, int | None]]]] = []
        while parameters:
            target = parameters.object(0)
            references = Parameters(parameters.group(1))
            listed = []
            while references:
                listed.append((references.required(0).unsigned(), references.number(1)))
            wanted.append((target, listed))
        if not wanted:
            raise RequestRejected(Reject.MISSING_PARAMETER)
        named = [
            self._reference(target, item, index) for target, listed in wanted
            for item, index in listed
        ]  # fmt: skip
        more = f", and {len(named) - MAX_LISTED} more" if len(named) > MAX_LISTED else ""
        request.command += f" {', '.join(named[:MAX_LISTED])}{more}"
        answer = b""
        for target, listed in wanted:
            for item, _ in listed:
                self._observe(target, item, request)
            answer += self._read_object(target, listed, state, largest)
            if len(answer) > largest:
                raise AnswerTooLong
        return answer

    def _read_object(
        self,
        wanted: ObjectID,
        listed: list[tuple[int, int | None]],
        state: DeviceState,
        largest: int,
    ) -> bytes:
        target: ObjectID | None = None
        missing = b""
        try:
            target = self.objects.resolve(wanted)
        except ObjectError as exc:
            missing = exc.encode()
        results = b""
        for item, index in listed:
            chosen = [item] if target is None else self.objects.select(target, item, state)
            for known in chosen:
                results += context(2, number(known))
                if index is not None:
                    results += context(3, number(index))
                if target is None:
                    results += group(5, missing)
                else:
                    try:
                        results += group(4, self.objects.read(target, known, index, state))
                    except ObjectError as exc:
                        results += group(5, exc.encode())
                if len(results) > largest:
                    raise AnswerTooLong
        return context(0, (target or wanted).encode()) + group(1, results)

    def _write(
        self, parameters: Parameters, request: Request, state: DeviceState, _largest: int
    ) -> bytes:
        request.tag = "ics:write"
        target = parameters.object(0)
        wanted = parameters.required(1).unsigned()
        index = parameters.number(2)
        value = parameters.group(3)
        priority = parameters.number(4)
        write = Write(target, wanted, index, value, priority)
        request.command += f" {self._describe(write)}"
        self._report_write([self._apply(write, state)], request)
        return b""

    def _describe(self, write: "Write") -> str:
        value = " ".join(element.describe() for element in write.value)
        described = f"{self._reference(write.target, write.property, write.index)} = {value}"
        return described if write.priority is None else f"{described} priority={write.priority}"

    def _apply(self, write: "Write", state: DeviceState) -> Point:
        priority = PRIORITIES if write.priority is None else write.priority
        if not 1 <= priority <= PRIORITIES:
            raise RequestRejected(Reject.OUT_OF_RANGE)
        target = self.objects.resolve(write.target)
        return self.objects.write(target, write.property, write.index, write.value, priority, state)

    @staticmethod
    def _report_write(points: list[Point], request: Request) -> None:
        request.finding = Finding(
            "bacnet-write",
            "process_control",
            "Changed values of the device, which control the process",
            "medium",
            f"{describe_points(points)}: {request.command}",
        )

    def _write_multiple(
        self, parameters: Parameters, request: Request, state: DeviceState, _largest: int
    ) -> bytes:
        request.tag = "ics:write"
        writes = []
        while parameters:
            target = parameters.object(0)
            listed = Parameters(parameters.group(1))
            while listed:
                writes.append(
                    Write(
                        target,
                        listed.required(0).unsigned(),
                        listed.number(1),
                        listed.group(2),
                        listed.number(3),
                    )
                )
        if not writes:
            raise RequestRejected(Reject.MISSING_PARAMETER)
        request.command += f" {', '.join(self._describe(write) for write in writes[:MAX_LISTED])}"
        points = []
        try:
            # As the standard asks, writes before the first one that fails stay in effect.
            for write in writes:
                try:
                    points.append(self._apply(write, state))
                except ObjectError as exc:
                    raise WriteFailed(exc, write) from None
        finally:
            if points:
                self._report_write(points, request)
        return b""

    # Control

    def _check_password(self, element: Element | None, request: Request) -> None:
        password = None if element is None else element.text()
        allowed = self._password is None or password == self._password
        if password is not None:
            request.password = (password, password == self._password)
        if not allowed:
            raise ObjectError(Failure.PASSWORD_FAILURE)

    def _communication_control(
        self, parameters: Parameters, request: Request, state: DeviceState, _largest: int
    ) -> bytes:
        request.tag = "ics:control"
        minutes = parameters.number(0)
        wanted = parameters.required(1).unsigned()
        password = parameters.optional(2)
        if wanted not in _COMMUNICATION:
            raise RequestRejected(Reject.OUT_OF_RANGE)
        request.command += f" {_COMMUNICATION[wanted]}"
        if minutes is not None:
            request.command += f" minutes={minutes}"
        if wanted == 1:
            request.finding = Finding(
                "bacnet-communication-disable",
                "denial_of_service",
                "Told the device to stop answering",
                "high",
                request.command,
            )
        self._check_password(password, request)
        state.silent = wanted == 1
        state.silent_until = time.monotonic() + minutes * 60 if minutes else None
        return b""

    def _reinitialize(
        self, parameters: Parameters, request: Request, state: DeviceState, _largest: int
    ) -> bytes:
        request.tag = "ics:control"
        wanted = parameters.required(0).unsigned()
        password = parameters.optional(1)
        if wanted not in _STATES:
            raise RequestRejected(Reject.OUT_OF_RANGE)
        request.command += f" {_STATES[wanted]}"
        request.finding = Finding(
            "bacnet-reinitialize",
            "device_control",
            "Tried to restart, back up or restore the device",
            "high",
            request.command,
        )
        self._check_password(password, request)
        if wanted not in _RESTARTS:
            raise ObjectError(Failure.SERVICE_REQUEST_DENIED)
        # Commands are lost in a restart, and the device answers again.
        state.commands.clear()
        state.silent = False
        return b""


@dataclass(frozen=True)
class Write:
    """One value to write."""

    target: ObjectID
    property: int
    index: int | None
    value: tuple[Element, ...]
    priority: int | None


class WriteFailed(Exception):
    """One of several writes failed."""

    def __init__(self, error: ObjectError, write: Write) -> None:
        super().__init__(str(error))
        self.error = error
        self.write = write

    def encode(self) -> bytes:
        failed = context(0, self.write.target.encode()) + context(1, number(self.write.property))
        if self.write.index is not None:
            failed += context(2, number(self.write.index))
        return group(0, self.error.encode()) + group(1, failed)
