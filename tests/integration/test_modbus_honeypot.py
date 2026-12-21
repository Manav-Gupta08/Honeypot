import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from pymodbus.client import AsyncModbusTcpClient
from pymodbus.pdu.diag_message import PDUreadDeviceInformation
from pymodbus.pdu.pdu import PDUexception

from honeypot.telemetry.events import EventType
from tests.integration.conftest import PluginStarter, RunningPlugin


@asynccontextmanager
async def connect(running: RunningPlugin) -> AsyncIterator[AsyncModbusTcpClient]:
    client = AsyncModbusTcpClient("127.0.0.1", port=running.port(), timeout=1, retries=0)
    assert await client.connect()
    try:
        yield client
    finally:
        client.close()


async def exchange(running: RunningPlugin, data: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", running.port())
    writer.write(data)
    await writer.drain()
    writer.write_eof()
    answer = await asyncio.wait_for(reader.read(), 5)
    writer.close()
    return answer


async def test_client_reads_changes_and_identifies(start_plugin: PluginStarter) -> None:
    running = await start_plugin("modbus")
    async with connect(running) as client:
        coils = await client.read_coils(0, count=4)
        assert coils.bits[:4] == [True, False, True, True]
        assert (await client.read_holding_registers(0, count=2)).registers == [240, 360]
        assert (await client.read_input_registers(2)).registers[0] > 1700

        assert not (await client.write_coil(0, False)).isError()
        assert (await client.read_input_registers(2)).registers == [0]
        assert not (await client.write_registers(100, [1, 2, 3])).isError()
        answer = await client.readwrite_registers(
            read_address=100, read_count=3, write_address=101, values=[9]
        )
        assert answer.registers == [1, 9, 3]

        identity = await client.read_device_information()
        assert isinstance(identity, PDUreadDeviceInformation)
        assert identity.information[0] == b"Schneider Electric"
        refused = await client.read_holding_registers(0, device_id=9)
        assert isinstance(refused, PDUexception)
        assert refused.exception_code == 11

    # The change lasts for this source address.
    async with connect(running) as client:
        assert (await client.read_coils(0)).bits[0] is False

    await running.flush()
    commands = [str(event.data["command"]) for event in running.events(EventType.COMMAND_EXECUTED)]
    assert commands[0] == "READ COILS unit=1 address=0 quantity=4"
    assert "WRITE SINGLE COIL unit=1 address=0 value=0x0000" in commands
    writes = running.events(EventType.EXPLOIT_ATTEMPT)
    assert [event.data["rule_id"] for event in writes] == ["modbus-write"] * 3
    assert writes[0].data["evidence"] == "pump_1_run (Run pump 1): coil 0 = 0"
    assert writes[0].data["category"] == "process_control"
    (identified,) = running.events(EventType.SERVICE_ENUMERATED)
    assert identified.data["rule_id"] == "modbus-identification"


async def test_listen_only_mode_silences_the_device(start_plugin: PluginStarter) -> None:
    running = await start_plugin("modbus")
    listen_only = bytes.fromhex("000100000006010800040000")
    read = bytes.fromhex("000200000006010300000001")
    restart = bytes.fromhex("000300000006010800010000")
    assert await exchange(running, listen_only + read) == b""
    answer = bytes.fromhex("0002000000050103" + "0200f0")
    assert await exchange(running, read + restart + read) == answer
    assert await exchange(running, restart + read) == restart + answer
    await running.flush()
    rules = [event.data["rule_id"] for event in running.events(EventType.EXPLOIT_ATTEMPT)]
    assert rules == ["modbus-listen-only", "modbus-restart", "modbus-restart"]


async def test_other_protocols_and_cut_off_messages(start_plugin: PluginStarter) -> None:
    running = await start_plugin("modbus")
    assert await exchange(running, b"GET / HTTP/1.0\r\n\r\n") == b""
    assert await exchange(running, bytes.fromhex("0001000000060103")) == b""
    assert await exchange(running, b"\x00\x01") == b""
    await running.flush()
    reasons = [event.data["reason"] for event in running.events(EventType.PROTOCOL_VIOLATION)]
    assert reasons == ["modbus_malformed", "modbus_incomplete", "modbus_incomplete"]


async def test_the_same_plant_over_another_profile(start_plugin: PluginStarter) -> None:
    running = await start_plugin("modbus", {"device_profile": "water-treatment"})
    async with connect(running) as client:
        registers = (await client.read_holding_registers(0, count=2)).registers
        value = client.convert_from_registers(registers, client.DATATYPE.FLOAT32)
        assert round(float(str(value)), 3) == 0.6
        refused = await client.read_device_information()
        assert isinstance(refused, PDUexception)
        assert refused.exception_code == 1
