"""The formats that Kubernetes clients speak."""

import json
import struct
from typing import Any

import pytest

from honeypot.common.errors import ConfigurationError
from honeypot.config.loader import parse_config
from honeypot.deception.cloud.kubernetes.cluster import KubernetesError
from honeypot.deception.cloud.kubernetes.documents import (
    json_patch,
    matches,
    merge,
    read_document,
    strategic_merge,
)
from honeypot.deception.cloud.kubernetes.protobuf import read_protobuf
from honeypot.deception.cloud.kubernetes.resources import RESOURCES, resource, table
from honeypot.deception.cloud.kubernetes.settings import KubernetesSettings
from honeypot.deception.cloud.kubernetes.websocket import (
    ChannelStream,
    accept_value,
    choose_protocol,
    encode_frame,
)
from honeypot.plugins.registry import create_registry


def field(number: int, value: bytes | str | int) -> bytes:
    """One field of a protocol buffer message. Everything here is shorter than 128 bytes."""
    if isinstance(value, int):
        return bytes((number << 3, value))
    data = value.encode() if isinstance(value, str) else value
    return bytes((number << 3 | 2, len(data))) + data


def envelope(version: str, kind: str, raw: bytes) -> bytes:
    return b"k8s\x00" + field(1, field(1, version) + field(2, kind)) + field(2, raw)


# Protocol buffers


def test_protobuf_as_kubectl_sends_it() -> None:
    namespace = (
        b'k8s\x00\n\x0f\n\x02v1\x12\tNamespace\x12\x1b\n\x13\n\x03foo\x12\x00\x1a\x00"\x00'
        b'*\x002\x008\x00B\x00\x12\x00\x1a\x02\n\x00\x1a\x00"\x00'
    )
    found = read_protobuf(namespace)
    assert found is not None
    assert (found["apiVersion"], found["kind"]) == ("v1", "Namespace")
    assert found["metadata"]["name"] == "foo"
    review = (
        b"k8s\x00\n2\n\x17authorization.k8s.io/v1\x12\x17SelfSubjectAccessReview\x12?\n\x10\n\x00"
        b'\x12\x00\x1a\x00"\x00*\x002\x008\x00B\x00\x12!\n\x1f\n\x07default\x12\x06create\x1a\x00'
        b'"\x00*\x04pods2\x00:\x00\x1a\x08\x08\x00\x12\x00\x1a\x00 \x00\x1a\x00"\x00'
    )
    found = read_protobuf(review)
    assert found is not None
    wanted = {"namespace": "default", "verb": "create", "resource": "pods"}
    assert found["spec"]["resourceAttributes"] == wanted


def test_protobuf_pod() -> None:
    volume = field(1, "host") + field(2, field(1, field(1, "/")))
    label = field(1, "app") + field(2, "x")
    container = (
        field(1, "a")
        + field(2, "alpine")
        + field(3, "sh")
        + field(4, "")
        + field(15, field(2, 1))
        + field(7, field(1, "A") + field(2, "1"))
    )
    pod = field(1, field(1, "evil") + field(11, label)) + field(
        2, field(1, volume) + field(2, container)
    )
    # Fields above number 15 need two bytes, and unknown ones are skipped.
    pod += bytes((0xF8, 0x7F, 1))
    assert read_protobuf(envelope("v1", "Pod", pod)) == {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "evil", "labels": {"app": "x"}},
        "spec": {
            "volumes": [{"name": "host", "hostPath": {"path": "/"}}],
            "containers": [
                {
                    "name": "a",
                    "image": "alpine",
                    "command": ["sh"],
                    "args": [""],
                    "securityContext": {"privileged": True},
                    "env": [{"name": "A", "value": "1"}],
                }
            ],
        },
    }


def test_protobuf_secret_and_numbers() -> None:
    entry = field(1, "k") + field(2, b"\x00\x01")
    found = read_protobuf(envelope("v1", "Secret", field(2, entry)))
    assert found is not None
    assert found["data"] == {"k": "AAE="}
    replicas = b"\x08" + b"\xff" * 9 + b"\x01"
    found = read_protobuf(envelope("apps/v1", "Deployment", field(2, replicas)))
    assert found is not None
    assert found["spec"] == {"replicas": -1}


def test_protobuf_that_cannot_be_read() -> None:
    assert read_protobuf(envelope("v1", "Event", b"")) is None
    for raw in (
        b"\xff",
        b"\x0a\x7f",
        b"\x0a" + b"\xff" * 11,
        b"\x0b",
        b"\x08\x01",
        b"\x12\x01\xff",
    ):
        with pytest.raises(ValueError, match=r"."):
            read_protobuf(envelope("v1", "Pod", raw))
    with pytest.raises(ValueError, match="not a Kubernetes object"):
        read_protobuf(b"{}")


# Documents


def test_documents() -> None:
    assert read_document(b'{"a": 1}', "application/json") == {"a": 1}
    assert read_document(b"a: [1, x]\nb: yes", "application/yaml") == {"a": [1, "x"], "b": True}
    assert read_document(b'{"a": 1}', "application/yaml") == {"a": 1}
    broken = read_document(b'{"a": "x\\uD800y", "b": "\\ud83d\\ude00"}', "application/json")
    assert broken == {"a": "x?y", "b": "\U0001f600"}


@pytest.mark.parametrize(
    ("body", "kind", "code"),
    [
        (b"", "application/json", 400),
        (b"\xff", "application/json", 400),
        (b"a: &x [1]\nb: *x", "application/yaml", 400),
        (b"a: !!python/object/apply:os.system [id]", "application/yaml", 400),
        (b"a: [", "application/yaml", 400),
        (b"a: " + b"x" * 70_000, "application/yaml", 400),
        (b"[" * 5000 + b"]" * 5000, "application/json", 400),
        (b"[" * 60 + b"]" * 60, "application/json", 413),
        (b"[" + b"0," * 30_000 + b"0]", "application/json", 413),
        (envelope("v1", "Event", b""), "application/vnd.kubernetes.protobuf", 415),
    ],
)
def test_documents_that_are_refused(body: bytes, kind: str, code: int) -> None:
    with pytest.raises(KubernetesError) as caught:
        read_document(body, kind)
    assert caught.value.code in (code, 413)


def test_merge_patch() -> None:
    assert merge({"a": {"b": 1, "c": 2}, "d": 3}, {"a": {"b": None}, "e": {"f": 4}}) == {
        "a": {"c": 2},
        "d": 3,
        "e": {"f": 4},
    }
    assert merge({"a": 1}, [1]) == [1]


def test_strategic_merge_patch() -> None:
    old = {"containers": [{"name": "a", "image": "1", "tty": True}, {"name": "b", "image": "2"}]}
    change = {
        "$setElementOrder/containers": [{"name": "a"}],
        "containers": [{"name": "a", "image": "3"}, {"name": "b", "$patch": "delete"}],
    }
    assert strategic_merge(old, change) == {
        "containers": [{"name": "a", "image": "3", "tty": True}]
    }
    assert strategic_merge({"args": ["x"]}, {"args": ["y"]}) == {"args": ["y"]}
    assert strategic_merge({"a": {"b": 1}}, {"a": {"$patch": "replace", "c": 2}}) == {"a": {"c": 2}}


def test_json_patch() -> None:
    old = {"a": [1, 2], "b/c": {"d": 1}}
    steps: list[dict[str, Any]] = [
        {"op": "test", "path": "/a/0", "value": 1},
        {"op": "add", "path": "/a/-", "value": 3},
        {"op": "remove", "path": "/a/0"},
        {"op": "replace", "path": "/b~1c/d", "value": 5},
    ]
    assert json_patch(old, steps) == {"a": [2, 3], "b/c": {"d": 5}}
    assert old == {"a": [1, 2], "b/c": {"d": 1}}
    broken: tuple[Any, ...] = (
        {},
        [1],
        [{"op": "remove", "path": "/x"}],
        [{"op": "add", "path": "/a/x", "value": 1}],
        [{"op": "add", "path": "/a/0/x", "value": 1}],
        [{"op": "test", "path": "/a/0", "value": 9}],
        [{"op": "move", "from": "/a", "path": "/x"}],
    )
    for bad in broken:
        with pytest.raises(KubernetesError):
            json_patch(old, bad)


def test_selectors() -> None:
    item = {"metadata": {"name": "a", "labels": {"app": "web", "tier": "x"}}}
    for labels in ("", "app", "app=web", "app==web,tier=x", "app in (db, web)", "!zone", "app!=db"):
        assert matches(item, labels, ""), labels
    for labels in ("zone", "app=db", "app notin (db,web)", "!app", "app!=web", "app=web,tier=y"):
        assert not matches(item, labels, ""), labels
    assert matches(item, "", "metadata.name=a")
    assert not matches(item, "", "metadata.name!=a")


# Tables


def test_every_resource_can_be_shown_as_a_table() -> None:
    odd = {"metadata": {"name": "a"}, "spec": [], "status": {"containerStatuses": 5}}
    for kind in RESOURCES:
        shown = table(kind, [{}, odd], "1")
        width = len(shown["columnDefinitions"])
        assert [len(row["cells"]) for row in shown["rows"]] == [width, width], kind.plural


def test_resources_are_described() -> None:
    names = [entry["name"] for entry in resource("pods").describe()]
    assert names == ["pods", "pods/attach", "pods/exec", "pods/log"]


# WebSocket


class Wire:
    """A connection that gives prepared bytes and keeps what is written."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.written = b""

    async def read(self, max_bytes: int = 65_536) -> bytes:
        # One byte at a time, so that every way to split a frame occurs.
        data, self.data = self.data[:1], self.data[1:]
        return data

    async def write(self, data: bytes) -> None:
        self.written += data


def masked(opcode: int, payload: bytes, *, final: bool = True) -> bytes:
    mask = b"\x01\x02\x03\x04"
    size = len(payload)
    head = bytes((0x80 * final | opcode,))
    head += bytes((0x80 | size,)) if size < 126 else b"\xfe" + struct.pack(">H", size)
    return head + mask + bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))


async def test_websocket_input() -> None:
    long = b"\x00" + b"x" * 300
    wire = Wire(
        masked(2, b"\x00id\n")
        + masked(2, b'\x04{"Width":80}')
        + masked(9, b"ping")
        + masked(2, b"\x00ex", final=False)
        + masked(0, b"it")
        + masked(2, long)
        + masked(8, b"")
    )
    stream = ChannelStream(wire)
    assert [await stream.read() for _ in range(5)] == [b"id\n", b"exit", long[1:], b"", b""]
    assert wire.written == b"\x8a\x04ping"


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\x82",
        b"\x82\x05hello",  # not masked
        b"\x82\xff" + b"\xff" * 8,  # far too long
        masked(2, b"\xff\x00"),  # end of the input in version 5
    ],
)
async def test_websocket_input_ends(data: bytes) -> None:
    assert await ChannelStream(Wire(data)).read() == b""


async def test_websocket_output() -> None:
    wire = Wire(b"")
    stream = ChannelStream(wire)
    await stream.write(b"")
    await stream.write(b"hi")
    assert wire.written == b"\x82\x03\x01hi"
    wire.written = b""
    await stream.finish(2)
    size = wire.written[3] if wire.written[1] == 126 else wire.written[1]
    start = 4 if wire.written[1] == 126 else 2
    if wire.written[1] == 126:
        size = int.from_bytes(wire.written[2:4], "big")
    status = json.loads(wire.written[start + 1 : start + size])
    assert status["details"]["causes"] == [{"reason": "ExitCode", "message": "2"}]
    assert wire.written.endswith(b"\x88\x02\x03\xe8")
    assert encode_frame(2, b"x" * 70_000)[:10] == b"\x82\x7f" + (70_000).to_bytes(8, "big")


def test_websocket_handshake() -> None:
    # The example of RFC 6455.
    assert accept_value("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    assert choose_protocol("v4.channel.k8s.io, v5.channel.k8s.io") == "v5.channel.k8s.io"
    assert choose_protocol("chat") is None


# Settings


@pytest.mark.parametrize(
    "settings",
    [
        {"pods": {"no-namespace": {"image": "a"}}},
        {"secrets": {"Default/x": {}}},
        {"version": "2.0"},
        {"tokens": [{"token": "short", "username": "a"}]},
    ],
)
def test_invalid_settings(settings: dict[str, Any], tmp_path: Any) -> None:
    config = parse_config(
        {"honeypots": [{"plugin": "kubernetes", "settings": settings}]}, base_dir=tmp_path
    )
    registry = create_registry(include_entry_points=False)
    with pytest.raises(ConfigurationError):
        registry.validate_settings(config.honeypots[0], base_dir=tmp_path)


def test_default_settings_are_valid() -> None:
    assert len(KubernetesSettings().pods) == 5
