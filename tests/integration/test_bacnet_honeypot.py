import asyncio
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import pytest
from bacpypes3.apdu import ErrorRejectAbortNack
from bacpypes3.app import Application
from bacpypes3.argparse import SimpleArgumentParser
from bacpypes3.pdu import Address
from bacpypes3.primitivedata import Null, ObjectIdentifier

from honeypot.network.udp import UDPListener
from honeypot.telemetry.events import EventType
from tests.integration.conftest import PluginStarter, RunningPlugin

LIMITS = {"connection_rate_per_source": 1000, "connection_burst_per_source": 1000}


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


@asynccontextmanager
async def client() -> AsyncIterator[Any]:
    address = f"127.0.0.1/32:{free_port()}"
    arguments = SimpleArgumentParser().parse_args(
        ["--address", address, "--instance", "999", "--name", "client"]
    )
    application = Application.from_args(arguments)
    try:
        yield application
    finally:
        application.close()


class Datagrams(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.received: asyncio.Queue[bytes] = asyncio.Queue()

    def datagram_received(self, data: bytes, addr: tuple[str | Any, int]) -> None:
        self.received.put_nowait(data)


@asynccontextmanager
async def raw(running: RunningPlugin) -> AsyncIterator[Any]:
    """A function that sends a datagram and returns the answer, or ``None``."""
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(
        Datagrams, remote_addr=("127.0.0.1", running.port(UDPListener))
    )

    async def exchange(data: str) -> str | None:
        transport.sendto(bytes.fromhex(data))
        try:
            return (await asyncio.wait_for(protocol.received.get(), 0.5)).hex()
        except TimeoutError:
            return None

    try:
        yield exchange
    finally:
        transport.close()


async def test_client_finds_reads_and_changes(start_plugin: PluginStarter) -> None:
    running = await start_plugin("bacnet", limits=LIMITS)
    peer = f"127.0.0.1:{running.port(UDPListener)}"
    async with client() as application:

        async def read(target: str, wanted: str) -> Any:
            call = application.read_property(peer, ObjectIdentifier(target), wanted)
            return await asyncio.wait_for(call, 10)

        async def write(target: str, value: Any) -> None:
            await asyncio.wait_for(
                application.write_property(
                    peer, ObjectIdentifier(target), "present-value", value, priority=8
                ),
                10,
            )

        (found,) = await asyncio.wait_for(application.who_is(0, 4194303, Address(peer)), 10)
        assert found.iAmDeviceIdentifier[1] == 240101
        assert found.vendorID == 24
        assert await read("device,4194303", "object-name") == "AHU-1"
        assert await read("device,240101", "model-name") == "ME812u-LGR"
        assert await read("device,240101", "object-list[0]") == 15
        assert str(await read("analog-input,1", "units")) == "degrees-celsius"
        assert await read("analog-input,4", "present-value") > 200
        await write("binary-output,1", "inactive")
        assert await read("analog-input,4", "present-value") == 0
        await write("binary-output,1", Null(()))
        assert await read("analog-input,4", "present-value") > 200
        await write("analog-value,1", 30.0)
        assert await read("analog-input,1", "present-value") > 29
        results = await asyncio.wait_for(
            application.read_property_multiple(
                peer, ["analog-value,1", ["present-value", "description"]]
            ),
            10,
        )
        assert [result[-1] for result in results] == [30.0, "Temperature to keep in the office"]
        with pytest.raises(ErrorRejectAbortNack, match="unknown-object"):
            await read("analog-input,99", "present-value")
    await running.flush()
    rules = {event.data["rule_id"] for event in running.events(EventType.SERVICE_ENUMERATED)}
    assert rules == {"bacnet-who-is", "bacnet-identification", "bacnet-object-list"}
    writes = running.events(EventType.EXPLOIT_ATTEMPT)
    assert [event.data["rule_id"] for event in writes] == ["bacnet-write"] * 3


async def test_answers_stay_within_the_limit_on_replies(start_plugin: PluginStarter) -> None:
    running = await start_plugin("bacnet")
    async with raw(running) as exchange:
        # The object list takes 98 bytes, more than three times the request.
        answer = await exchange("810a0011" + "0104" + "0005010c" + "0c023fffff" + "194c")
        assert answer == "810a0009" + "0100" + "710104"
    await running.flush()
    (event,) = running.events(EventType.COMMAND_EXECUTED)
    assert event.data["command"] == "READ PROPERTY device,4194303 object-list"


async def test_other_networks_and_broadcast_management(start_plugin: PluginStarter) -> None:
    running = await start_plugin("bacnet")
    async with raw(running) as exchange:
        assert await exchange("810b000c0120ffff00ff1008") is not None
        assert await exchange("810b000c0120000500ff1008") is None
        assert await exchange("810400120a00000fbac00120ffff00ff1008") is not None
        assert await exchange("810b000801800005") is None
        assert await exchange("810500060e10") == "810000060030"
        assert await exchange("81020004") == "810000060020"
        assert await exchange("810b0007018000") is None
    await running.flush()
    (finding,) = running.events(EventType.EXPLOIT_ATTEMPT)
    assert finding.data["rule_id"] == "bacnet-broadcast-management"
    assert finding.data["evidence"] == "REGISTER FOREIGN DEVICE 0e10"
    rules = [event.data["rule_id"] for event in running.events(EventType.SERVICE_ENUMERATED)]
    assert rules == ["bacnet-who-is", "bacnet-network"]


async def test_password_and_silence(start_plugin: PluginStarter) -> None:
    running = await start_plugin("bacnet", {"password": "filters"})

    def disable(password: bytes) -> str:
        apdu = b"\x00\x05\x01\x11\x19\x01\x2d" + bytes([len(password) + 1]) + b"\0" + password
        return (b"\x81\x0a\x00" + bytes([len(apdu) + 6]) + b"\x01\x04" + apdu).hex()

    who_is = "810b000801001008"
    async with raw(running) as exchange:
        assert await exchange(disable(b"guess")) == "810a000d0100" + "500111" + "9104" + "911a"
        assert await exchange(who_is) is not None
        assert await exchange(disable(b"filters")) == "810a00090100" + "200111"
        assert await exchange(who_is) is None
    await running.flush()
    attempts = running.events(EventType.AUTHENTICATION_ATTEMPT)
    assert [event.data["password"] for event in attempts] == ["guess", "filters"]
    assert len(running.events(EventType.AUTHENTICATION_SUCCESS)) == 1


async def test_malformed_datagrams(start_plugin: PluginStarter) -> None:
    running = await start_plugin("bacnet")
    async with raw(running) as exchange:
        for data in ("ffff", "810a0005", "810a0005" + "02", "810a0009" + "0100" + "20010c"):
            assert await exchange(data) is None
        assert await exchange("810c0004") is None
    await running.flush()
    reasons = [event.data["reason"] for event in running.events(EventType.PROTOCOL_VIOLATION)]
    assert reasons == ["bacnet_malformed"] * 3 + ["bacnet_unexpected"]
