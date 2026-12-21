import asyncio
import hashlib
import struct
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import ParamSpec, TypeVar

import pytest
from snap7.client import Client
from snap7.error import S7Error
from snap7.type import Block

from honeypot.telemetry.events import EventType
from tests.integration.conftest import PluginStarter, RunningPlugin

P = ParamSpec("P")
T = TypeVar("T")


async def call(function: Callable[P, T], *args: P.args, **kwargs: P.kwargs) -> T:
    """Run a call of the blocking client library."""
    return await asyncio.wait_for(asyncio.to_thread(function, *args, **kwargs), 20)


@asynccontextmanager
async def connect(running: RunningPlugin, slot: int = 2) -> AsyncIterator[Client]:
    client = Client()
    await call(client.connect, "127.0.0.1", 0, slot, running.port())
    try:
        yield client
    finally:
        await call(client.disconnect)


async def exchange(running: RunningPlugin, data: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", running.port())
    writer.write(data)
    await writer.drain()
    writer.write_eof()
    answer = await asyncio.wait_for(reader.read(), 5)
    writer.close()
    return answer


def rules(running: RunningPlugin) -> list[object]:
    return [event.data["rule_id"] for event in running.events(EventType.EXPLOIT_ATTEMPT)]


async def test_client_reads_and_changes_the_process(start_plugin: PluginStarter) -> None:
    running = await start_plugin("s7comm")
    async with connect(running) as client:
        assert client.pdu_length == 240
        assert struct.unpack(">f", await call(client.db_read, 2, 0, 4))[0] == pytest.approx(0.6)
        assert (await call(client.ab_read, 0, 1)) == b"\x07"
        assert struct.unpack(">f", await call(client.db_read, 1, 0, 4))[0] > 100
        await call(client.ab_write, 0, bytearray(b"\x06"))
        assert (await call(client.db_read, 1, 0, 4)) == bytes(4)
        with pytest.raises(S7Error):
            await call(client.db_read, 77, 0, 4)

    # The change lasts for this source address.
    async with connect(running) as client:
        assert (await call(client.ab_read, 0, 1)) == b"\x06"

    await running.flush()
    commands = [str(event.data["command"]) for event in running.events(EventType.COMMAND_EXECUTED)]
    assert commands[:3] == [
        "CONNECT tsap=0102 (rack 0, slot 2)",
        f"SETUP COMMUNICATION pdu={Client().pdu_length}",
        "READ VAR P#DB2.DBX0.0 BYTE 4",
    ]
    assert "WRITE VAR P#Q 0.0 BYTE 1 = 06" in commands
    (write,) = running.events(EventType.EXPLOIT_ATTEMPT)
    assert write.data["rule_id"] == "s7-write"
    assert str(write.data["evidence"]).startswith("intake_pump (Run the intake pump), ")


async def test_client_identifies_the_controller(start_plugin: PluginStarter) -> None:
    running = await start_plugin("s7comm", {"serial_number": "S C-TEST1234"})
    async with connect(running) as client:
        info = await call(client.get_cpu_info)
        assert info.ModuleTypeName == b"CPU 315-2 PN/DP"
        assert info.SerialNumber == b"S C-TEST1234"
        assert info.ASName == b"SIMATIC 300(1)"
        assert info.Copyright == b"Original Siemens Equipment"
        order = await call(client.get_order_code)
        assert order.OrderCode == b"6ES7 315-2EH14-0AB0"
        assert (order.V1, order.V2, order.V3) == (3, 2, 8)
        assert (await call(client.get_cp_info)).MaxPduLength == 240
        assert (await call(client.get_protection)).sch_rel == 1
        blocks = await call(client.list_blocks)
        assert (blocks.OBCount, blocks.DBCount, blocks.SDBCount) == (7, 3, 0)
        assert await call(client.list_blocks_of_type, Block.DB, 10) == [1, 2, 10]
        details = await call(client.get_block_info, Block.DB, 1)
        assert (details.BlkNumber, details.MC7Size) == (1, 64)
        clock = await call(client.get_plc_datetime)
        assert abs((clock.replace(tzinfo=UTC) - datetime.now(UTC)).total_seconds()) < 5
    await running.flush()
    found = {event.data["rule_id"] for event in running.events(EventType.SERVICE_ENUMERATED)}
    assert found == {"s7-identification", "s7-protection", "s7-block-list"}


async def test_client_controls_and_programs_the_controller(start_plugin: PluginStarter) -> None:
    running = await start_plugin("s7comm")
    code = bytes(range(256)) * 3
    async with connect(running) as client:
        assert await call(client.get_cpu_state) == "S7CpuStatusRun"
        await call(client.plc_stop)
        assert await call(client.get_cpu_state) == "S7CpuStatusStop"
        await call(client.plc_hot_start)
        assert await call(client.get_cpu_state) == "S7CpuStatusRun"
        assert len(await call(client.upload, 2)) == 32
        await call(client.download, bytearray(code), 50)
        assert 50 in await call(client.list_blocks_of_type, Block.DB, 10)
        moment = datetime.now(UTC) - timedelta(days=5000)
        await call(client.set_plc_datetime, moment)
        assert (await call(client.get_plc_datetime)).date() == moment.date()
    await running.flush()
    assert rules(running) == [
        "s7-stop",
        "s7-start",
        "s7-block-upload",
        "s7-block-download",
        "s7-clock-set",
    ]
    (upload,) = running.events(EventType.FILE_UPLOADED)
    assert upload.data["filename"] == "DB50"
    assert upload.data["size"] == len(code)
    assert upload.data["sha256"] == hashlib.sha256(code).hexdigest()
    assert upload.data["truncated"] is False


async def test_password(start_plugin: PluginStarter) -> None:
    running = await start_plugin("s7comm", {"password": "plant1"})
    async with connect(running) as client:
        with pytest.raises(S7Error):
            await call(client.plc_stop)
        with pytest.raises(S7Error):
            await call(client.set_session_password, "guess")
        await call(client.set_session_password, "plant1")
        await call(client.plc_stop)
        assert await call(client.get_cpu_state) == "S7CpuStatusStop"
    await running.flush()
    attempts = running.events(EventType.AUTHENTICATION_ATTEMPT)
    assert [event.data["password"] for event in attempts] == ["guess", "plant1"]
    assert len(running.events(EventType.AUTHENTICATION_SUCCESS)) == 1


async def test_blocks_larger_than_the_limit(start_plugin: PluginStarter) -> None:
    running = await start_plugin("s7comm", {"max_block_bytes": 1024})
    async with connect(running) as client:
        with pytest.raises((S7Error, OSError)):
            await call(client.download, bytearray(3000), 50)
    await running.flush()
    (upload,) = running.events(EventType.FILE_UPLOADED)
    assert upload.data["truncated"] is True
    assert int(str(upload.data["size"])) < 1300
    (violation,) = running.events(EventType.PROTOCOL_VIOLATION)
    assert "block larger than 1024 bytes" in str(violation.data["detail"])


CONNECT = bytes.fromhex("0300001611e00000000100c0010ac1020100c2020102")


async def test_addresses_without_a_module_are_refused(start_plugin: PluginStarter) -> None:
    running = await start_plugin("s7comm")
    answer = await exchange(running, CONNECT[:-1] + b"\x05")
    assert answer.hex() == "0300000b06800001000003"
    await running.flush()
    (command,) = running.events(EventType.COMMAND_EXECUTED)
    assert command.data["command"] == "CONNECT tsap=0105 (rack 0, slot 5)"


async def test_messages_in_parts_and_malformed_ones(start_plugin: PluginStarter) -> None:
    running = await start_plugin("s7comm")
    setup = bytes.fromhex("32010000000100080000f0000001000101e0")
    first = b"\x03\x00\x00\x0c\x02\xf0\x00" + setup[:5]
    second = b"\x03\x00\x00\x14\x02\xf0\x80" + setup[5:]
    answer = await exchange(running, CONNECT + first + second)
    assert answer.endswith(bytes.fromhex("f0000001000100f0"))
    await exchange(running, CONNECT + first)
    await exchange(running, CONNECT + b"\x03\x00\x00\x0b\x02\xf0\x80\x72\x01\x00\x00")
    await exchange(running, b"GET / HTTP/1.0\r\n\r\n")
    await exchange(running, b"\x03\x00\x00\x07\x02\xf0\x80")
    await running.flush()
    reasons = [event.data["reason"] for event in running.events(EventType.PROTOCOL_VIOLATION)]
    assert reasons == ["s7_incomplete", "s7_malformed", "s7_malformed", "s7_malformed"]
