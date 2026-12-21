import struct
import time
from datetime import UTC, datetime, timedelta

import pytest

from honeypot.deception.ics.bacnet.codec import (
    NPDU,
    BACnetError,
    Element,
    ObjectID,
    Reject,
    RequestRejected,
    Tag,
    bits,
    bvlc,
    context,
    encode_npdu,
    enumerated,
    group,
    number,
    object_id,
    parse_bvlc,
    parse_npdu,
    parse_tags,
    real,
    tag,
    text,
    unsigned,
)
from honeypot.deception.ics.bacnet.device import Device, Outcome
from honeypot.deception.ics.bacnet.objects import DeviceState, Failure, Objects, Property
from honeypot.deception.ics.profile import load_builtin_device_profile

PROFILE = load_builtin_device_profile("air-handling")
DEVICE = ObjectID(8, 240101)
ANY = ObjectID(8, 4194303)
ZONE = ObjectID(0, 1)
SETPOINT = ObjectID(2, 1)
FAN = ObjectID(4, 1)
NULL = tag(Tag.NULL, b"")


class Client:
    def __init__(self, password: str | None = None) -> None:
        self.device = Device(Objects(PROFILE), password)
        self.state = DeviceState()

    def send(self, apdu: bytes) -> Outcome:
        outcome = self.device.handle(apdu, self.state)
        assert outcome is not None
        return outcome

    def ask(self, service: int, data: bytes = b"", *, sizes: int = 5) -> Outcome:
        return self.send(bytes([0, sizes, 7, service]) + data)

    def tell(self, service: int, data: bytes = b"") -> Outcome:
        return self.send(bytes([0x10, service]) + data)

    def read(self, target: ObjectID, wanted: int, index: int | None = None) -> bytes:
        """The value of a property, without the tags around it."""
        data = context(0, target.encode()) + context(1, number(wanted))
        if index is not None:
            data += context(2, number(index))
        answer = self.ask(12, data).answer
        assert answer is not None
        assert answer[:3] == b"\x30\x07\x0c"
        return answer[answer.index(b"\x3e") + 1 : -1]

    def write(
        self, target: ObjectID, value: bytes, *, wanted: int = 85, priority: int | None = None
    ) -> Outcome:
        data = context(0, target.encode()) + context(1, number(wanted)) + group(3, value)
        if priority is not None:
            data += context(4, number(priority))
        return self.ask(15, data)


def failure(outcome: Outcome) -> int:
    """The error code of an answer that is an error."""
    assert outcome.answer is not None
    assert outcome.answer[0] == 0x50
    return outcome.answer[-1]


def rejection(outcome: Outcome) -> int:
    assert outcome.answer is not None
    assert outcome.answer[:2] == b"\x60\x07"
    return outcome.answer[2]


class TestLayers:
    def test_datagram(self) -> None:
        assert bvlc(0x0A, b"\x01\x00").hex() == "810a00060100"
        assert parse_bvlc(bytes.fromhex("810a00060100")) == (0x0A, b"\x01\x00")
        for data in ("810a0005", "820a0004", "81"):
            with pytest.raises(BACnetError):
                parse_bvlc(bytes.fromhex(data))

    def test_routed_messages(self) -> None:
        routed = parse_npdu(bytes.fromhex("012c" + "ffff00" + "0005010a" + "ff" + "1008"))
        assert routed.destination == 0xFFFF
        assert routed.payload == b"\x10\x08"
        assert encode_npdu(b"\x20", routed).hex() == "0120" + "0005010a" + "ff" + "20"
        assert encode_npdu(b"\x20", NPDU(b"")).hex() == "010020"
        assert parse_npdu(b"\x01\x80\x00").is_network_message

    @pytest.mark.parametrize("data", ["", "0200aa", "0100", "0120ffff", "012800050a01"])
    def test_malformed_network_layer(self, data: str) -> None:
        with pytest.raises(BACnetError):
            parse_npdu(bytes.fromhex(data))


class TestTags:
    def test_encoding(self) -> None:
        assert unsigned(300).hex() == "22012c"
        assert enumerated(0).hex() == "9100"
        assert real(72.0).hex() == "4442900000"
        assert text("AHU").hex() == "7400414855"
        assert bits([True, False, True]).hex() == "8205a0"
        assert object_id(ObjectID(0, 5)).hex() == "c400000005"
        assert context(3, bytes(300))[:4].hex() == "3dfe012c"
        assert tag(200, b"\x01", context=True).hex() == "f9c801"

    def test_values_are_read_as_written(self) -> None:
        long = "a" * 300
        elements = parse_tags(unsigned(70000) + text(long) + group(3, NULL + real(1.5)))
        assert elements[0].unsigned() == 70000
        assert elements[1].text() == long
        assert elements[2].children is not None
        assert [child.describe() for child in elements[2].children] == ["null", "1.5"]

    @pytest.mark.parametrize(
        ("element", "expected"),
        [
            (Element(Tag.BOOLEAN, False, b"\x01"), "true"),
            (Element(Tag.INTEGER, False, b"\xff"), "-1"),
            (Element(Tag.OBJECT, False, DEVICE.encode()), "device,240101"),
            (Element(Tag.TEXT, False, b"\0a\n"), "'a\\n'"),
            (Element(Tag.OCTETS, False, b"\xab"), "ab"),
            (Element(2, True, b"\x05"), "05"),
            (Element(1, True, children=(Element(0, False),)), "{null}"),
        ],
    )
    def test_description(self, element: Element, expected: str) -> None:
        assert element.describe() == expected

    @pytest.mark.parametrize(
        "data", ["22", "0e", "0f", "1e0f", "25", "f9", "2605", "0c0000", "0e" * 200]
    )
    def test_malformed_tags(self, data: str) -> None:
        with pytest.raises(RequestRejected):
            parse_tags(bytes.fromhex(data))


class TestReading:
    def test_identity(self) -> None:
        client = Client()
        for target in (DEVICE, ANY):
            assert client.read(target, Property.OBJECT_IDENTIFIER) == object_id(DEVICE)
        assert client.read(DEVICE, Property.VENDOR_IDENTIFIER) == unsigned(24)
        assert client.read(DEVICE, Property.MODEL_NAME) == text("ME812u-LGR")
        assert client.read(DEVICE, Property.DEVICE_ADDRESS_BINDING) == b""

    def test_the_device_number_can_be_set(self) -> None:
        device = Device(Objects(PROFILE, 77))
        outcome = device.handle(b"\x10\x08", DeviceState())
        assert outcome is not None
        assert outcome.answer is not None
        assert object_id(ObjectID(8, 77)) in outcome.answer

    def test_arrays(self) -> None:
        client = Client()
        everything = client.read(DEVICE, Property.OBJECT_LIST)
        assert len(everything) == 15 * 5
        assert client.read(DEVICE, Property.OBJECT_LIST, 0) == unsigned(15)
        assert client.read(DEVICE, Property.OBJECT_LIST, 1) == object_id(DEVICE)
        data = context(0, DEVICE.encode()) + context(1, b"\x4c") + context(2, b"\x10")
        assert failure(client.ask(12, data)) == Failure.INVALID_ARRAY_INDEX
        data = context(0, DEVICE.encode()) + context(1, b"\x4d") + context(2, b"\x01")
        assert failure(client.ask(12, data)) == Failure.NOT_AN_ARRAY

    def test_points(self) -> None:
        client = Client()
        value = client.read(ZONE, Property.PRESENT_VALUE)
        assert struct.unpack(">f", value[1:])[0] == pytest.approx(21.5, abs=0.5)
        assert client.read(ZONE, Property.UNITS) == enumerated(62)
        assert client.read(FAN, Property.PRESENT_VALUE) == enumerated(1)
        assert client.read(FAN, Property.PRIORITY_ARRAY) == NULL * 16
        assert client.read(ZONE, Property.OBJECT_NAME) == text("zone_temperature")

    def test_missing_objects_and_properties(self) -> None:
        client = Client()
        missing = context(0, ObjectID(0, 99).encode()) + context(1, b"\x55")
        outcome = client.ask(12, missing)
        assert outcome.answer == bytes.fromhex("50070c" + "9101" + "911f")
        unknown = context(0, ZONE.encode()) + context(1, b"\x57")
        assert failure(client.ask(12, unknown)) == Failure.UNKNOWN_PROPERTY

    def test_wrong_parameters(self) -> None:
        client = Client()
        assert rejection(client.ask(12)) == Reject.MISSING_PARAMETER
        assert rejection(client.ask(12, unsigned(1))) == Reject.INVALID_TAG
        short = context(0, b"\x01") + context(1, b"\x55")
        assert rejection(client.ask(12, short)) == Reject.INVALID_PARAMETER_TYPE
        assert rejection(client.ask(14)) == Reject.MISSING_PARAMETER
        assert rejection(client.ask(99, b"\x01")) == Reject.UNRECOGNIZED_SERVICE

    def test_several_properties(self) -> None:
        client = Client()
        wanted = context(0, b"\x55") + context(0, b"\x57") + context(1, b"\x01")
        data = context(0, FAN.encode()) + group(1, wanted)
        data += context(0, ObjectID(0, 99).encode()) + group(1, context(0, b"\x55"))
        outcome = client.ask(14, data)
        assert outcome.answer is not None
        assert outcome.answer[3:] == (
            context(0, FAN.encode())
            + group(
                1,
                context(2, b"\x55") + group(4, enumerated(1))
                + context(2, b"\x57") + context(3, b"\x01") + group(4, NULL),
            )
            + context(0, ObjectID(0, 99).encode())
            + group(1, context(2, b"\x55") + group(5, enumerated(1) + enumerated(31)))
        )  # fmt: skip
        assert outcome.request.command == (
            "READ PROPERTY MULTIPLE binary-output,1 present-value, "
            "binary-output,1 priority-array[1], analog-input,99 present-value"
        )

    def test_all_properties(self) -> None:
        client = Client()

        def ask(wanted: int) -> bytes:
            data = context(0, DEVICE.encode()) + group(1, context(0, number(wanted)))
            answer = client.ask(14, data).answer
            assert answer is not None
            return answer

        everything, required, optional = map(ask, (8, 105, 80))
        assert text("Level 1 plant room") in everything
        assert text("Level 1 plant room") in optional
        assert text("Level 1 plant room") not in required
        assert len(required) + len(optional) == len(everything) + 10

    def test_answers_that_do_not_fit_are_aborted(self) -> None:
        client = Client()
        data = context(0, DEVICE.encode()) + context(1, b"\x4c")
        assert client.ask(12, data, sizes=0).answer == b"\x71\x07\x04"
        everything = context(0, DEVICE.encode()) + group(1, context(0, b"\x08"))
        assert client.ask(14, everything * 80).answer == b"\x71\x07\x04"
        assert client.send(b"\x08\x05\x07\x00\x04\x0c").answer == b"\x71\x07\x04"


class TestWriting:
    def test_a_command_changes_the_process_until_it_is_relinquished(self) -> None:
        client = Client()
        outcome = client.write(FAN, enumerated(0), priority=8)
        assert outcome.answer == b"\x20\x07\x0f"
        assert outcome.request.finding is not None
        assert outcome.request.finding.rule_id == "bacnet-write"
        assert outcome.request.finding.evidence == (
            "supply_fan_command (Run the supply fan): "
            "WRITE PROPERTY binary-output,1 present-value = 0 priority=8"
        )
        assert client.read(ObjectID(0, 4), Property.PRESENT_VALUE) == real(0.0)
        assert client.read(ObjectID(3, 1), Property.PRESENT_VALUE) == enumerated(0)
        assert client.read(FAN, Property.PRIORITY_ARRAY, 8) == enumerated(0)
        client.write(FAN, enumerated(1))
        assert client.read(FAN, Property.PRESENT_VALUE) == enumerated(0)
        client.write(FAN, NULL, priority=8)
        assert client.read(FAN, Property.PRESENT_VALUE) == enumerated(1)

    @pytest.mark.parametrize(
        ("target", "value", "wanted", "code"),
        [
            (ObjectID(0, 99), real(1), 85, Failure.UNKNOWN_OBJECT),
            (ZONE, real(1), 85, Failure.WRITE_ACCESS_DENIED),
            (DEVICE, text("x"), 77, Failure.WRITE_ACCESS_DENIED),
            (SETPOINT, text("x"), 9999, Failure.UNKNOWN_PROPERTY),
            (SETPOINT, unsigned(1), 85, Failure.INVALID_DATA_TYPE),
            (SETPOINT, b"", 85, Failure.INVALID_DATA_TYPE),
            (SETPOINT, real(float("inf")), 85, Failure.VALUE_OUT_OF_RANGE),
            (FAN, enumerated(2), 85, Failure.VALUE_OUT_OF_RANGE),
            (FAN, real(1), 85, Failure.INVALID_DATA_TYPE),
        ],
    )
    def test_refused_writes(self, target: ObjectID, value: bytes, wanted: int, code: int) -> None:
        client = Client()
        outcome = client.write(target, value, wanted=wanted)
        assert failure(outcome) == code
        assert outcome.request.finding is None
        assert not client.state.changed()

    def test_wrong_priority(self) -> None:
        assert rejection(Client().write(FAN, enumerated(0), priority=17)) == Reject.OUT_OF_RANGE

    def test_several_writes_stop_at_the_first_failure(self) -> None:
        client = Client()

        def entry(target: ObjectID, value: bytes) -> bytes:
            return context(0, target.encode()) + group(1, context(0, b"\x55") + group(2, value))

        good = entry(SETPOINT, real(30.0))
        assert client.ask(16, good).answer == b"\x20\x07\x10"
        outcome = client.ask(16, entry(FAN, enumerated(0)) + entry(ZONE, real(1)) + good)
        assert outcome.answer is not None
        assert outcome.answer[3:] == group(0, enumerated(2) + enumerated(40)) + group(
            1, context(0, ZONE.encode()) + context(1, b"\x55")
        )
        assert client.state.changed() == {"zone_setpoint": 30.0, "supply_fan_command": 0}
        assert outcome.request.finding is not None
        assert outcome.request.finding.evidence.startswith("supply_fan_command (")
        assert rejection(client.ask(16)) == Reject.MISSING_PARAMETER


class TestDiscovery:
    def test_who_is(self) -> None:
        client = Client()
        expected = bytes.fromhex("1000" + "c40203a9e5" + "2205c4" + "9103" + "2118")
        assert client.tell(8).answer == expected
        near = context(0, number(240000)) + context(1, number(241000))
        assert client.tell(8, near).answer == expected
        far = client.tell(8, context(0, b"\x01") + context(1, b"\x05"))
        assert far.answer is None
        assert far.request.command == "WHO IS 1..5"
        assert client.tell(8, context(0, b"\x01")).answer is None

    def test_who_has(self) -> None:
        client = Client()
        found = object_id(DEVICE) + object_id(FAN) + text("supply_fan_command")
        assert client.tell(7, context(2, FAN.encode())).answer == b"\x10\x01" + found
        named = client.tell(7, context(3, b"\0supply_fan_command"))
        assert named.answer == b"\x10\x01" + found
        assert client.tell(7, context(3, b"\0nothing")).answer is None
        assert client.tell(7, context(2, ObjectID(0, 99).encode())).answer is None
        assert client.tell(7).answer is None

    def test_other_messages_are_only_recorded(self) -> None:
        client = Client()
        assert client.tell(5, unsigned(1)).request.command == "TEXT MESSAGE 1"
        assert client.tell(99).request.command == "UNCONFIRMED SERVICE 99"
        for apdu in (b"\x20\x01\x0c", b"\x10", b"\x00\x05"):
            assert client.device.handle(apdu, client.state) is None


class TestControl:
    def control(self, wanted: int, *, minutes: int | None = None, password: str = "") -> bytes:
        data = b"" if minutes is None else context(0, number(minutes))
        data += context(1, number(wanted))
        return data + (context(2, b"\0" + password.encode()) if password else b"")

    def test_silencing_the_device(self) -> None:
        client = Client()
        outcome = client.ask(17, self.control(1))
        assert outcome.answer == b"\x20\x07\x11"
        assert outcome.request.finding is not None
        assert outcome.request.finding.rule_id == "bacnet-communication-disable"
        assert client.tell(8).answer is None
        assert client.ask(12, context(0, FAN.encode()) + context(1, b"\x55")).answer is None
        assert client.write(FAN, enumerated(0)).answer is None
        assert not client.state.changed()
        assert client.ask(17, self.control(0)).answer == b"\x20\x07\x11"
        assert client.tell(8).answer is not None
        client.ask(17, self.control(2))
        assert client.tell(8).answer is not None

    def test_silence_ends_by_itself(self) -> None:
        client = Client()
        outcome = client.ask(17, self.control(1, minutes=5))
        assert outcome.request.command.endswith("DISABLE minutes=5")
        assert client.state.silent_until == pytest.approx(time.monotonic() + 300, abs=5)
        assert client.tell(8).answer is None
        client.state.silent_until = time.monotonic() - 1
        assert client.tell(8).answer is not None

    def test_restart(self) -> None:
        client = Client()
        client.write(FAN, enumerated(0))
        client.ask(17, self.control(1))
        outcome = client.ask(20, context(0, b"\x00"))
        assert outcome.answer == b"\x20\x07\x14"
        assert outcome.request.command == "REINITIALIZE DEVICE COLDSTART"
        assert client.read(FAN, Property.PRESENT_VALUE) == enumerated(1)
        backup = client.ask(20, context(0, b"\x02"))
        assert failure(backup) == Failure.SERVICE_REQUEST_DENIED
        assert rejection(client.ask(20, context(0, b"\x63"))) == Reject.OUT_OF_RANGE

    def test_password(self) -> None:
        client = Client("filters")
        assert failure(client.ask(17, self.control(1))) == Failure.PASSWORD_FAILURE
        wrong = client.ask(17, self.control(1, password="guess"))
        assert failure(wrong) == Failure.PASSWORD_FAILURE
        assert wrong.request.password == ("guess", False)
        assert client.tell(8).answer is not None
        right = client.ask(17, self.control(1, password="filters"))
        assert right.request.password == ("filters", True)
        assert client.tell(8).answer is None

    def test_clock(self) -> None:
        client = Client()
        moment = datetime.now(UTC) - timedelta(days=5000)
        date = bytes([moment.year - 1900, moment.month, moment.day, moment.isoweekday()])
        clock = bytes([moment.hour, moment.minute, moment.second, 0])
        outcome = client.tell(6, tag(Tag.DATE, date) + tag(Tag.TIME, clock))
        assert outcome.answer is None
        assert outcome.request.finding is not None
        assert outcome.request.finding.rule_id == "bacnet-time-set"
        assert client.read(DEVICE, Property.LOCAL_DATE) == tag(Tag.DATE, date)
        for data in (b"", tag(Tag.DATE, b"\xff" * 4) + tag(Tag.TIME, b"\xff" * 4)):
            assert client.tell(6, data).request.finding is None

    def test_files(self) -> None:
        outcome = Client().ask(7, object_id(ObjectID(10, 1)))
        assert rejection(outcome) == Reject.UNRECOGNIZED_SERVICE
        assert outcome.request.finding is not None
        assert outcome.request.finding.rule_id == "bacnet-file-write"
