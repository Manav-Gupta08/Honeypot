import asyncio
import socket
import struct
from dataclasses import dataclass

from honeypot.network.tcp import TCPListener
from honeypot.network.udp import UDPListener
from honeypot.plugins.base import InteractionLevel
from honeypot.telemetry.events import EventType, Transport
from tests.integration.conftest import PluginStarter, RunningPlugin

A, NS, CNAME, SOA, TXT, AAAA, OPT, AXFR, ANY = 1, 2, 5, 6, 16, 28, 41, 252, 255
IN, CH = 1, 3
RD = 0x0100


def query(
    name: str,
    qtype: int = A,
    qclass: int = IN,
    *,
    ident: int = 0x1234,
    flags: int = 0,
    edns: tuple[int, int] | None = None,
) -> bytes:
    """Build a query by hand. ``edns`` is ``(udp_size, version)``."""
    header = struct.pack("!HHHHHH", ident, flags, 1, 0, 0, int(edns is not None))
    labels = [label for label in name.split(".") if label]
    qname = b"".join(bytes([len(label)]) + label.encode() for label in labels) + b"\x00"
    message = header + qname + struct.pack("!HH", qtype, qclass)
    if edns is not None:
        size, version = edns
        message += b"\x00" + struct.pack("!HHIH", OPT, size, version << 16, 0)
    return message


def read_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    end = None
    while True:
        size = data[offset]
        if size >= 0xC0:
            end = end or offset + 2
            offset = ((size & 0x3F) << 8) | data[offset + 1]
            continue
        if size == 0:
            return ".".join(labels) + ".", end or offset + 1
        labels.append(data[offset + 1 : offset + 1 + size].decode())
        offset += size + 1


@dataclass
class RR:
    name: str
    type: int
    cls: int
    ttl: int
    data: bytes
    offset: int


@dataclass
class Reply:
    raw: bytes
    ident: int
    flags: int
    question: tuple[str, int, int] | None
    answers: list[RR]
    authority: list[RR]
    additional: list[RR]

    @property
    def rcode(self) -> int:
        return self.flags & 0xF

    def has(self, bit: int) -> bool:
        return bool(self.flags & bit)

    def target(self, record: RR) -> str:
        return read_name(self.raw, record.offset)[0]


def parse(raw: bytes) -> Reply:
    ident, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", raw)
    offset = 12
    question = None
    if qd:
        name, offset = read_name(raw, offset)
        qtype, qclass = struct.unpack_from("!HH", raw, offset)
        question = (name, qtype, qclass)
        offset += 4
    sections: list[list[RR]] = []
    for count in (an, ns, ar):
        records = []
        for _ in range(count):
            name, offset = read_name(raw, offset)
            rtype, rclass, ttl, length = struct.unpack_from("!HHIH", raw, offset)
            offset += 10
            records.append(RR(name, rtype, rclass, ttl, raw[offset : offset + length], offset))
            offset += length
        sections.append(records)
    assert offset == len(raw)
    return Reply(raw, ident, flags, question, *sections)


def udp_exchange(port: int, message: bytes, *, wait: float = 2.0) -> bytes | None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(wait)
        client.sendto(message, ("127.0.0.1", port))
        try:
            return client.recv(65535)
        except TimeoutError:
            return None


async def udp(running: RunningPlugin, message: bytes, *, wait: float = 2.0) -> Reply | None:
    raw = await asyncio.to_thread(udp_exchange, running.port(UDPListener), message, wait=wait)
    return None if raw is None else parse(raw)


async def tcp(running: RunningPlugin, *messages: bytes) -> list[Reply]:
    reader, writer = await asyncio.open_connection("127.0.0.1", running.port(TCPListener))
    replies = []
    try:
        for message in messages:
            writer.write(struct.pack("!H", len(message)) + message)
            await writer.drain()
            (length,) = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), 5))
            replies.append(parse(await asyncio.wait_for(reader.readexactly(length), 5)))
    finally:
        writer.close()
        await writer.wait_closed()
    return replies


async def test_answers_a_record_with_authority(start_plugin: PluginStarter) -> None:
    dns = await start_plugin("dns")
    reply = await udp(dns, query("example.com", flags=RD, ident=0xBEEF))
    assert reply is not None
    assert reply.ident == 0xBEEF
    assert reply.has(0x8000)  # QR
    assert reply.has(0x0400)  # AA
    assert reply.has(RD)
    assert not reply.has(0x0080)  # RA: never offers recursion
    assert reply.rcode == 0
    assert reply.question == ("example.com.", A, IN)
    assert [(rr.name, rr.type, rr.data) for rr in reply.answers] == [
        ("example.com.", A, socket.inet_aton("192.0.2.10"))
    ]
    await dns.flush()
    (event,) = dns.events(EventType.QUERY_RECEIVED)
    assert event.data == {
        "name": "example.com.",
        "query_type": "A",
        "query_class": "IN",
        "opcode": "QUERY",
        "recursion_desired": True,
        "response_code": "NOERROR",
        "transaction_id": 0xBEEF,
    }
    assert event.transport == Transport.UDP
    (started,) = dns.events(EventType.SESSION_STARTED)
    assert started.data["interaction_level"] == InteractionLevel.APPLICATION


async def test_follows_cname_and_keeps_query_case(start_plugin: PluginStarter) -> None:
    dns = await start_plugin("dns")
    reply = await udp(dns, query("WWW.Example.COM"))
    assert reply is not None
    # Names are compressed case-insensitively, so later names may take the query's case.
    assert [(rr.name.lower(), rr.type) for rr in reply.answers] == [
        ("www.example.com.", CNAME),
        ("example.com.", A),
    ]
    assert reply.answers[0].name == "WWW.Example.COM."
    assert reply.target(reply.answers[0]).lower() == "example.com."


async def test_missing_names_and_types(start_plugin: PluginStarter) -> None:
    dns = await start_plugin("dns")
    missing = await udp(dns, query("nothing.example.com"))
    assert missing is not None
    assert missing.rcode == 3  # NXDOMAIN
    assert not missing.answers
    (soa,) = missing.authority
    assert (soa.name, soa.type) == ("example.com.", SOA)
    nodata = await udp(dns, query("mail.example.com", AAAA))
    assert nodata is not None
    assert nodata.rcode == 0
    assert not nodata.answers
    assert [rr.type for rr in nodata.authority] == [SOA]


async def test_foreign_names_are_refused_and_recursion_is_recorded(
    start_plugin: PluginStarter,
) -> None:
    dns = await start_plugin("dns")
    reply = await udp(dns, query("www.google.com", flags=RD))
    assert reply is not None
    assert reply.rcode == 5  # REFUSED
    assert not reply.has(0x0400)
    assert not reply.answers
    assert not reply.authority
    await dns.flush()
    (probe,) = dns.events(EventType.SERVICE_ENUMERATED)
    assert probe.data["rule_id"] == "dns-open-resolver-probe"
    assert probe.data["resource"] == "www.google.com."
    (event,) = dns.events(EventType.QUERY_RECEIVED)
    assert event.data["response_code"] == "REFUSED"
    assert "dns:open-resolver" in event.tags


async def test_version_query(start_plugin: PluginStarter) -> None:
    dns = await start_plugin("dns")
    reply = await udp(dns, query("version.bind", TXT, CH))
    assert reply is not None
    (record,) = reply.answers
    assert (record.type, record.cls) == (TXT, CH)
    assert record.data == b"\x0d9.16.1-Ubuntu"
    hostname = await udp(dns, query("hostname.bind", TXT, CH))
    assert hostname is not None
    assert hostname.rcode == 5
    await dns.flush()
    rules = [event.data["rule_id"] for event in dns.events(EventType.SERVICE_ENUMERATED)]
    assert rules == ["dns-version-query", "dns-hostname-query"]


async def test_any_gets_a_minimal_answer(start_plugin: PluginStarter) -> None:
    dns = await start_plugin("dns")
    reply = await udp(dns, query("example.com", ANY, edns=(4096, 0)))
    assert reply is not None
    assert len({rr.type for rr in reply.answers}) == 1
    (opt,) = reply.additional
    assert (opt.type, opt.cls) == (OPT, 1232)
    full = await start_plugin("dns", {"minimal_any": False})
    every = await tcp(full, query("example.com", ANY))
    assert {rr.type for rr in every[0].answers} == {SOA, NS, A, AAAA, 15, TXT}
    await dns.flush()
    (event,) = dns.events(EventType.QUERY_RECEIVED)
    assert "dns:any" in event.tags


async def test_amplification_guard_truncates_udp_replies(start_plugin: PluginStarter) -> None:
    # With a ratio of 1 a reply may be no larger than the query, so only an empty,
    # truncated reply fits and a real resolver would retry over TCP.
    dns = await start_plugin("dns", limits={"max_response_ratio": 1.0})
    reply = await udp(dns, query("example.com", TXT))
    assert reply is not None
    assert reply.has(0x0200)  # TC
    assert not reply.answers
    over_tcp = await tcp(dns, query("example.com", TXT))
    assert not over_tcp[0].has(0x0200)
    assert over_tcp[0].answers
    await dns.flush()
    events = dns.events(EventType.QUERY_RECEIVED)
    assert "dns:truncated" in events[0].tags
    assert "dns:truncated" not in events[1].tags


async def test_large_answers_are_truncated_to_the_client_limit(
    start_plugin: PluginStarter,
) -> None:
    records = [{"name": "big", "type": "TXT", "value": f"{index:03d}" * 60} for index in range(6)]
    dns = await start_plugin(
        "dns",
        {"zones": [{"origin": "example.net", "records": records}]},
        limits={"max_response_ratio": 100},
    )
    plain = await udp(dns, query("big.example.net", TXT))
    assert plain is not None
    assert plain.has(0x0200)
    assert len(plain.raw) <= 512
    larger = await udp(dns, query("big.example.net", TXT, edns=(4096, 0)))
    assert larger is not None
    assert not larger.has(0x0200)
    assert len(larger.answers) == 6
    assert len(larger.raw) <= 1232


async def test_tcp_queries_and_zone_transfer(start_plugin: PluginStarter) -> None:
    dns = await start_plugin("dns")
    first, transfer = await tcp(dns, query("vpn.example.com"), query("example.com", AXFR))
    assert first.answers[0].data == socket.inet_aton("192.0.2.30")
    assert transfer.rcode == 5
    assert not transfer.answers
    await dns.flush()
    (attempt,) = dns.events(EventType.SERVICE_ENUMERATED)
    assert attempt.data["rule_id"] == "dns-zone-transfer"
    assert attempt.data["resource"] == "example.com."
    assert all(event.transport == Transport.TCP for event in dns.events(EventType.QUERY_RECEIVED))


async def test_wildcards_and_custom_zones(start_plugin: PluginStarter) -> None:
    dns = await start_plugin(
        "dns",
        {
            "zones": [
                {
                    "origin": "corp.example",
                    "records": [
                        {"name": "*", "type": "A", "value": "198.51.100.7"},
                        {"name": "db.internal", "type": "A", "value": "198.51.100.8"},
                    ],
                }
            ]
        },
    )
    wild = await udp(dns, query("anything.corp.example"))
    assert wild is not None
    assert [(rr.name, rr.data) for rr in wild.answers] == [
        ("anything.corp.example.", socket.inet_aton("198.51.100.7"))
    ]
    # "internal" exists between db.internal and the zone, so it is not a wildcard match.
    empty = await udp(dns, query("internal.corp.example"))
    assert empty is not None
    assert (empty.rcode, empty.answers) == (0, [])
    ns = await udp(dns, query("corp.example", NS))
    assert ns is not None
    assert ns.target(ns.answers[0]) == "ns1.corp.example."


async def test_edns_version_and_malformed_queries(start_plugin: PluginStarter) -> None:
    dns = await start_plugin("dns")
    badvers = await udp(dns, query("example.com", edns=(1232, 1)))
    assert badvers is not None
    assert badvers.rcode == 0
    assert badvers.additional[0].ttl >> 24 == 1  # extended rcode 16 (BADVERS)
    two_questions = bytearray(query("example.com"))
    two_questions[5] = 2
    formerr = await udp(dns, bytes(two_questions))
    assert formerr is not None
    assert formerr.rcode == 1
    assert formerr.question is None
    assert await udp(dns, b"\x00\x01garbage", wait=0.3) is None
    response = bytearray(query("example.com"))
    response[2] |= 0x80
    assert await udp(dns, bytes(response), wait=0.3) is None
    await dns.flush()
    reasons = [event.data["reason"] for event in dns.events(EventType.PROTOCOL_VIOLATION)]
    assert reasons == ["dns_malformed", "dns_malformed", "dns_unexpected_response"]
