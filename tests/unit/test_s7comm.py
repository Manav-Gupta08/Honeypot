import struct
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from honeypot.deception.ics.profile import load_builtin_device_profile
from honeypot.deception.ics.s7comm.codec import (
    COTP,
    Block,
    ConnectionRequest,
    Error,
    Function,
    Kind,
    Message,
    S7FrameError,
    connection_confirm,
    cotp_type,
    decode_password,
    disconnect_request,
    find_blocks,
    parse_connection_request,
    parse_items,
    parse_message,
    parse_service,
    parse_values,
    tpkt_length,
)
from honeypot.deception.ics.s7comm.cpu import CPU, ConnectionState, ControllerState, Outcome
from honeypot.deception.ics.s7comm.settings import S7commSettings
from honeypot.deception.ics.s7comm.status import decode_time, encode_time, random_serial_number

PROFILE = load_builtin_device_profile("water-treatment")
CONNECT = bytes.fromhex("11e00000000100c0010ac1020100c2020102")


def item(area: int, address: int, count: int = 1, *, kind: int = 2, block: int = 0) -> bytes:
    return struct.pack(">BBBBHHB", 0x12, 10, 0x10, kind, count, block, area) + address.to_bytes(
        3, "big"
    )


def read_connection_request(packet: bytes) -> ConnectionRequest:
    assert cotp_type(packet) == COTP.CONNECTION_REQUEST
    return parse_connection_request(packet)


class Client:
    """Sends requests to a controller the way one connection does."""

    def __init__(self, **settings: Any) -> None:
        self.cpu = CPU(PROFILE, S7commSettings.model_validate(settings))
        self.state = ControllerState()
        self.connection = ConnectionState(pdu_size=240)

    def job(self, parameters: bytes, data: bytes = b"") -> Outcome:
        message = Message(Kind.JOB, 7, parameters, data)
        return self.cpu.handle(message, self.connection, self.state)

    def read(self, *items: bytes) -> bytes:
        return self.job(bytes([4, len(items)]) + b"".join(items)).answer.data

    def write(self, address: bytes, value: bytes, *, transport: int = 4) -> Outcome:
        length = len(value) * 8 if transport == 4 else len(value)
        data = struct.pack(">BBH", 0, transport, length) + value
        return self.job(b"\x05\x01" + address, data)

    def ask(self, group: int, subfunction: int, payload: bytes = b"") -> Outcome:
        parameters = bytes([0, 1, 0x12, 4, 0x11, 0x40 | group, subfunction, 0])
        data = struct.pack(">BBH", 0xFF, 9, len(payload)) + payload
        message = Message(Kind.USERDATA, 7, parameters, data)
        return self.cpu.handle(message, self.connection, self.state)

    def everything(self, group: int, subfunction: int, payload: bytes = b"") -> bytes:
        """The whole answer of a userdata request, fetched in as many parts as needed."""
        answer = self.ask(group, subfunction, payload).answer
        assert answer.parameters[-2:] == b"\0\0"
        data = answer.data[4:]
        while answer.parameters[9]:
            follow = bytes([0, 1, 0x12, 8, 0x12, 0x40 | group, subfunction]) + bytes(5)
            message = Message(Kind.USERDATA, 7, follow, b"\x0a\0\0\0")
            answer = self.cpu.handle(message, self.connection, self.state).answer
            data += answer.data[4:]
        return data

    def error(self, group: int, subfunction: int, payload: bytes = b"") -> int:
        answer = self.ask(group, subfunction, payload).answer
        assert answer.data == b"\x0a\0\0\0"
        return int.from_bytes(answer.parameters[-2:], "big")


def service(name: str, argument: bytes = b"") -> bytes:
    return (
        b"\x28\0\0\0\0\0\0\xfd"
        + struct.pack(">H", len(argument))
        + argument
        + bytes([len(name)])
        + name.encode()
    )


STOP = b"\x29\0\0\0\0\0\x09P_PROGRAM"


class TestTransport:
    def test_packet_length(self) -> None:
        assert tpkt_length(bytes.fromhex("03000016")) == 18
        for header in ("04000016", "03000005", "0300ffff"):
            with pytest.raises(S7FrameError):
                tpkt_length(bytes.fromhex(header))

    def test_connection(self) -> None:
        assert cotp_type(CONNECT) == 0xE0
        request = parse_connection_request(CONNECT)
        assert request.destination == b"\x01\x02"
        confirm = connection_confirm(request, 0x4431)
        assert confirm.hex() == "0300001611d00001443100c0010ac1020100c2020102"
        assert disconnect_request(request).hex() == "0300000b06800001000003"

    @pytest.mark.parametrize("packet", ["11e0", "03e000000001", "09e00000000100c00a"])
    def test_malformed_connection_requests(self, packet: str) -> None:
        data = bytes.fromhex(packet)
        with pytest.raises(S7FrameError):
            read_connection_request(data)

    @pytest.mark.parametrize(
        ("raw", "message"),
        [
            ("72010000", "S7comm-plus"),
            ("3201", "not an S7comm"),
            ("41424344454647484950", "not an S7comm"),
            ("32010000000100080000f0", "do not match"),
            ("3203000000010000000000", "cut off"),
        ],
    )
    def test_malformed_messages(self, raw: str, message: str) -> None:
        with pytest.raises(S7FrameError, match=message):
            parse_message(bytes.fromhex(raw))

    def test_messages_are_read_as_written(self) -> None:
        for message in (
            Message(Kind.JOB, 1, b"\x04", b"ab"),
            Message(Kind.ACK_DATA, 2, b"\x05\x01", b"\xff", error=0xD241),
        ):
            assert parse_message(message.encode()) == message


class TestCodec:
    @pytest.mark.parametrize(
        ("raw", "text"),
        [
            (item(0x84, 32, 4, block=1), "P#DB1.DBX4.0 BYTE 4"),
            (item(0x82, 11, kind=1), "P#Q 1.3 BOOL 1"),
            (item(0x1D, 5, kind=0x1D), "P#T 5 TIMER 1"),
            (item(0x99, 0), "address " + item(0x99, 0).hex()),
        ],
    )
    def test_addresses(self, raw: bytes, text: str) -> None:
        (parsed,) = parse_items(b"\x04\x01" + raw)
        assert str(parsed) == text

    @pytest.mark.parametrize("parameters", [b"\x04", b"\x04\x01", b"\x04\x01\x12\x0a\x10"])
    def test_cut_off_addresses(self, parameters: bytes) -> None:
        with pytest.raises(S7FrameError):
            parse_items(parameters)

    def test_written_values(self) -> None:
        data = bytes.fromhex(
            "0004000801" + "00" + "00030001" + "01" + "00" + "00070004" + "3f800000"
        )
        assert parse_values(data, 3) == [b"\x01", b"\x01", b"\x3f\x80\x00\x00"]
        for cut in (data[:3], data[:9], data[:-1]):
            with pytest.raises(S7FrameError):
                parse_values(cut, 3)

    def test_block_names(self) -> None:
        assert find_blocks(b"\x01\x000800001P0A00010P") == [Block("OB", 1), Block("DB", 10)]
        assert Block("DB", 1).encode() == b"_0A00001P"

    def test_services(self) -> None:
        assert parse_service(STOP).name == "P_PROGRAM"
        assert parse_service(service("P_PROGRAM", b"C ")).argument == b"C "
        for parameters in (b"\x28", STOP[:-1], service("_INSE")[:-2]):
            with pytest.raises(S7FrameError):
                parse_service(parameters)

    def test_password(self) -> None:
        encoded = bytearray()
        for index, byte in enumerate(b"secret  "):
            encoded.append(byte ^ 0x55 ^ (encoded[index - 2] if index > 1 else 0))
        assert decode_password(bytes(encoded)) == "secret"

    def test_time(self) -> None:
        moment = datetime.now(UTC)
        moment = moment.replace(microsecond=moment.microsecond // 1000 * 1000)
        assert decode_time(encode_time(moment)) == moment
        for data in (b"", b"\xff" * 8, b"\x24\x13" + b"\x01" * 6):
            with pytest.raises(ValueError):  # noqa: PT011 - any of several messages
                decode_time(data)

    def test_serial_numbers_differ(self) -> None:
        assert len({random_serial_number() for _ in range(20)}) > 15


class TestVariables:
    def test_setup(self) -> None:
        client = Client()
        answer = client.job(bytes.fromhex("f0000001000103c0")).answer
        assert answer.parameters.hex() == "f0000001000100f0"
        assert client.job(bytes.fromhex("f000000000ff0010")).answer.parameters.hex() == (
            "f000000100080070"
        )

    def test_reading(self) -> None:
        client = Client()
        data = client.read(item(0x84, 0, 4, block=2))
        assert data.hex() == "ff040020" + struct.pack(">f", 0.6).hex()
        assert client.read(item(0x82, 0, kind=1)) == b"\xff\x03\x00\x01\x01"
        assert client.read(item(0x82, 3, kind=1)) == b"\xff\x03\x00\x01\x00"
        assert client.read(item(0x82, 0)) == b"\xff\x04\x00\x08\x07"
        real = client.read(item(0x84, 0, kind=8, block=2))
        assert real[:4].hex() == "ff070004"
        assert client.read(item(0x1D, 5, 2, kind=0x1D)).hex() == "ff09000400000000"

    def test_several_items_are_padded(self) -> None:
        data = Client().read(item(0x82, 0), item(0x82, 0, kind=1), item(0x84, 0, block=9))
        assert data.hex() == "ff04000807" + "00" + "ff03000101" + "00" + "0a000000"

    @pytest.mark.parametrize(
        ("address", "code"),
        [
            (item(0x84, 0, block=99), 0x0A),
            (item(0x84, 63 * 8, 2, block=1), 0x05),
            (item(0x84, 0, 0, block=1), 0x05),
            (item(0x84, 3, block=1), 0x05),
            (item(0x82, 0, 2, kind=1), 0x06),
            (item(0x99, 0), 0x06),
            (item(0x82, 0, kind=0x77), 0x06),
        ],
    )
    def test_wrong_addresses(self, address: bytes, code: int) -> None:
        client = Client()
        assert client.read(address) == bytes([code, 0, 0, 0])
        outcome = client.write(address, b"\x01")
        assert outcome.answer.data == bytes([code])
        assert outcome.request.finding is None
        assert not client.state.memory.written

    def test_an_answer_larger_than_a_message_is_refused(self) -> None:
        client = Client()
        assert len(client.read(item(0x83, 0, 222))) == 226
        outcome = client.job(b"\x04\x01" + item(0x83, 0, 223))
        assert (outcome.answer.kind, outcome.answer.error) == (Kind.ACK, Error.WRONG_PDU_SIZE)
        # Refused items and padding count as well.
        missing = item(0x84, 0, block=99)
        assert len(client.read(item(0x83, 0, 217), missing)) == 226
        outcome = client.job(b"\x04\x02" + item(0x83, 0, 219) + missing)
        assert outcome.answer.error == Error.WRONG_PDU_SIZE

    def test_writing_one_bit_keeps_the_others(self) -> None:
        client = Client()
        outcome = client.write(item(0x82, 0, kind=1), b"\x00", transport=3)
        assert outcome.answer.data == b"\xff"
        assert outcome.request.finding is not None
        assert outcome.request.finding.evidence == (
            "intake_pump (Run the intake pump): P#Q 0.0 BOOL 1 = 00"
        )
        assert client.read(item(0x82, 0))[4] == 6
        assert client.read(item(0x81, 0))[4] == 6
        assert client.read(item(0x84, 0, 4, block=1))[4:] == bytes(4)

    def test_writing_a_setpoint(self) -> None:
        client = Client()
        client.write(item(0x84, 0, 4, block=2), struct.pack(">f", 5.0))
        (chlorine,) = struct.unpack(">f", client.read(item(0x84, 64, 4, block=1))[4:])
        assert chlorine == pytest.approx(5, abs=0.05)

    def test_values_of_the_wrong_length_are_not_written(self) -> None:
        client = Client()
        outcome = client.write(item(0x84, 0, 4, block=2), b"\x01")
        assert outcome.answer.data == b"\x06"
        assert not client.state.memory.written

    def test_unknown_functions(self) -> None:
        outcome = Client().job(b"\x77")
        assert outcome.answer.error == Error.NOT_AVAILABLE
        assert outcome.request.command == "FUNCTION 0x77"
        with pytest.raises(S7FrameError, match="unexpected message"):
            Client().cpu.handle(Message(3, 1, b"\x04"), ConnectionState(240), ControllerState())


class TestControl:
    def test_stop_and_start(self) -> None:
        client = Client()
        outcome = client.job(STOP)
        assert outcome.answer.parameters == b"\x29"
        assert outcome.request.finding is not None
        assert outcome.request.finding.rule_id == "s7-stop"
        assert client.everything(4, 1, b"\x04\x24\0\0")[11] == 0x84
        assert client.read(item(0x84, 0, 4, block=1))[4:] == bytes(4)
        outcome = client.job(service("P_PROGRAM"))
        assert outcome.request.finding is not None
        assert outcome.request.finding.rule_id == "s7-start"
        assert client.everything(4, 1, b"\x04\x24\0\0")[11] == 0x58
        assert client.read(item(0x84, 0, 4, block=1))[4:] != bytes(4)

    def test_deleting_blocks(self) -> None:
        client = Client()
        outcome = client.job(service("_DELE", b"\x01\x000800035P"))
        assert outcome.request.command == "PI SERVICE _DELE OB35"
        assert outcome.answer.error == 0
        assert Block("OB", 35) not in client.cpu.blocks(client.state)
        outcome = client.job(service("_DELE", b"\x01\x000800035P"))
        assert outcome.answer.error == Error.BLOCK_NOT_FOUND

    def test_unknown_services(self) -> None:
        outcome = Client().job(service("_XXXX"))
        assert outcome.answer.error == Error.NOT_AVAILABLE
        assert outcome.request.finding is None

    def test_clock(self) -> None:
        client = Client()
        now = client.everything(7, 1)
        assert len(now) == 10
        assert abs((decode_time(now[2:]) - datetime.now(UTC)).total_seconds()) < 5
        moment = datetime.now(UTC) - timedelta(days=5000)
        outcome = client.ask(7, 2, b"\0\x20" + encode_time(moment))
        assert outcome.request.finding is not None
        assert outcome.request.finding.rule_id == "s7-clock-set"
        changed = decode_time(client.everything(7, 1)[2:])
        assert abs((changed - moment).total_seconds()) < 5
        assert client.error(7, 2, b"\0" * 10) == Error.NOT_AVAILABLE


class TestInformation:
    def test_module_identification(self) -> None:
        data = Client().everything(4, 1, b"\x00\x11\x00\x01")
        assert data[:8].hex() == "00110001001c0004"
        assert data[10:30] == b"6ES7 315-2EH14-0AB0 "
        assert data[88:92] == b"V\x03\x02\x08"

    def test_components(self) -> None:
        client = Client(serial_number="S C-TEST1234")
        data = client.everything(4, 1, b"\x00\x1c\x00\x00")
        assert data[:8].hex() == "001c000000220007"
        assert len(data) == 8 + 7 * 34
        for text in (b"SIMATIC 300(1)", b"CPU 315-2 PN/DP", b"S C-TEST1234", b"WTP Line 1"):
            assert text in data
        one = client.everything(4, 1, b"\x01\x1c\x00\x05")
        assert one[:8].hex() == "011c000500220001"
        assert one[10:22] == b"S C-TEST1234"

    def test_serial_number_is_random(self) -> None:
        first, second = (Client().everything(4, 1, b"\x01\x1c\x00\x05") for _ in range(2))
        assert first != second

    def test_missing_lists(self) -> None:
        client = Client()
        assert client.error(4, 1, b"\x00\x99\0\0") == Error.INFORMATION_NOT_AVAILABLE
        assert client.error(4, 1, b"\x01\x1c\0\x63") == Error.INDEX_NOT_AVAILABLE
        assert client.error(4, 1, b"\x02\x32\0\0") == Error.INDEX_NOT_AVAILABLE
        assert client.error(1, 1) == Error.NOT_AVAILABLE

    def test_continuing_nothing(self) -> None:
        client = Client()
        follow = Message(Kind.USERDATA, 1, bytes.fromhex("000112081244010100000000"), b"")
        answer = client.cpu.handle(follow, client.connection, client.state).answer
        assert int.from_bytes(answer.parameters[-2:], "big") == Error.NOT_AVAILABLE

    def test_blocks(self) -> None:
        client = Client()
        counts = client.everything(3, 1)
        assert b"0A\x00\x03" in counts
        assert b"08\x00\x07" in counts
        numbers = client.everything(3, 2, b"0A")
        assert [entry[0] for entry in struct.iter_unpack(">HBB", numbers)] == [1, 2, 10]
        assert client.error(3, 2, b"0B") == Error.NO_MORE_BLOCKS
        information = client.everything(3, 3, b"0A00001A")
        assert len(information) == 78
        assert struct.unpack_from(">H", information, 40) == (64,)
        assert client.error(3, 3, b"0A00099A") == Error.BLOCK_NOT_FOUND


class TestProgram:
    def upload(self, client: Client, name: bytes) -> bytes:
        start = client.job(b"\x1d" + bytes(7) + b"\x09_" + name + b"A").answer
        assert start.error == 0
        data = b""
        while True:
            answer = client.job(b"\x1e" + bytes(6) + b"\x07").answer
            data += answer.data[4:]
            if not answer.parameters[1]:
                break
        assert len(data) == int(start.parameters[9:])
        assert client.job(b"\x1f" + bytes(6) + b"\x07").answer.parameters == b"\x1f"
        return data

    def test_copying_blocks(self) -> None:
        client = Client()
        block = self.upload(client, b"0A00002")
        assert block[36:40] == struct.pack(">f", 0.6)
        assert struct.unpack_from(">H", block, 34) == (32,)
        assert self.upload(client, b"0800001")[36:38] == b"\x65\x00"
        assert len(self.upload(client, b"0A00010")) == 200

    @pytest.mark.parametrize("name", [b"0A00099", b"0D00001"])
    def test_blocks_that_cannot_be_copied(self, name: bytes) -> None:
        answer = Client().job(b"\x1d" + bytes(7) + b"\x09_" + name + b"A").answer
        assert answer.error == Error.BLOCK_NOT_FOUND
        assert Client().job(b"\x1e" + bytes(7)).answer.error == Error.NOT_AVAILABLE

    def test_download_request(self) -> None:
        client = Client()
        outcome = client.job(b"\x1a\0\x01" + bytes(5) + b"\x09_0800001P\x0d1000100000028")
        assert outcome.request.download == Block("OB", 1)
        assert outcome.answer.parameters == bytes([Function.REQUEST_DOWNLOAD])
        client.cpu.store_block(Block("OB", 200), 100, client.state)
        assert client.cpu.blocks(client.state)[Block("OB", 200)] == 28


class TestPassword:
    @staticmethod
    def encode(password: bytes) -> bytes:
        encoded = bytearray()
        for index, byte in enumerate(password.ljust(8)):
            encoded.append(byte ^ 0x55 ^ (encoded[index - 2] if index > 1 else 0))
        return bytes(encoded)

    def test_a_password_protects_the_program_but_not_the_process(self) -> None:
        client = Client(password="plant1")
        for request in (
            STOP,
            service("_DELE", b"\x01\x000800035P"),
            b"\x1d" + bytes(7) + b"\x09_0A00001A",
            b"\x1a\0\x01" + bytes(5) + b"\x09_0800001P",
        ):
            outcome = client.job(request)
            assert outcome.answer.error == Error.PROTECTED
            assert outcome.request.finding is not None
            assert outcome.request.download is None
        assert client.state.memory.running
        assert client.write(item(0x82, 0), b"\x00").answer.data == b"\xff"

        outcome = client.ask(5, 1, self.encode(b"wrong"))
        assert outcome.request.password == ("wrong", False)
        assert client.error(5, 1, self.encode(b"wrong")) == Error.WRONG_PASSWORD
        outcome = client.ask(5, 1, self.encode(b"plant1"))
        assert outcome.request.password == ("plant1", True)
        assert outcome.answer.parameters[-2:] == b"\0\0"
        assert client.job(STOP).answer.error == 0
        client.ask(5, 2)
        assert client.job(service("P_PROGRAM")).answer.error == Error.PROTECTED

    def test_without_a_password(self) -> None:
        client = Client()
        outcome = client.ask(5, 1, self.encode(b"guess"))
        assert outcome.request.password == ("guess", False)
        assert client.error(5, 1, self.encode(b"guess")) == Error.NO_PASSWORD_NEEDED
        assert client.error(5, 2) == Error.NO_PASSWORD_TO_CLEAR

    def test_protection_is_reported(self) -> None:
        open_level = Client().everything(4, 1, b"\x02\x32\x00\x04")
        protected = Client(password="x").everything(4, 1, b"\x02\x32\x00\x04")
        assert struct.unpack_from(">HHH", open_level, 10) == (1, 0, 1)
        assert struct.unpack_from(">HHH", protected, 10) == (1, 3, 3)


class TestSettings:
    @pytest.mark.parametrize(
        ("settings", "message"),
        [
            ({"device_profile": "pump-station"}, "has no s7 section"),
            ({"password": "too long for it"}, "password"),
        ],
    )
    def test_wrong_settings(self, settings: dict[str, Any], message: str) -> None:
        with pytest.raises(ValidationError, match=message):
            S7commSettings.model_validate(settings)
