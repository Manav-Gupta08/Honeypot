"""The WebSocket protocol, as far as ``kubectl exec`` and ``attach`` need it.

Kubernetes sends the streams of a command over one connection. The first byte of
every message names the stream it belongs to.
"""

import base64
import hashlib
import json
import struct

from honeypot.network.stream import ByteStream, IncompleteMessageError, StreamBuffer

MAX_MESSAGE_BYTES = 65_536
PROTOCOLS = ("v5.channel.k8s.io", "v4.channel.k8s.io")
_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_TEXT, _BINARY, _CLOSE, _PING, _PONG = 1, 2, 8, 9, 10
_STDIN, _STDOUT, _ERROR, _CLOSE_STREAM = 0, 1, 3, 255


def accept_value(key: str) -> str:
    """The value that proves to a client that the server speaks WebSocket."""
    digest = hashlib.sha1((key + _GUID).encode(), usedforsecurity=False).digest()
    return base64.b64encode(digest).decode()


def choose_protocol(offered: str) -> str | None:
    """The best streaming protocol among the ones a client offers."""
    names = {name.strip() for name in offered.split(",")}
    return next((name for name in PROTOCOLS if name in names), None)


def encode_frame(opcode: int, payload: bytes) -> bytes:
    size = len(payload)
    if size < 126:
        head = struct.pack(">BB", 0x80 | opcode, size)
    elif size < 65_536:
        head = struct.pack(">BBH", 0x80 | opcode, 126, size)
    else:
        head = struct.pack(">BBQ", 0x80 | opcode, 127, size)
    return head + payload


class ChannelStream:
    """The standard streams of a command, seen from the side that runs it."""

    def __init__(self, stream: ByteStream) -> None:
        self._stream = stream
        self._buffer = StreamBuffer(stream)
        self._closed = False

    async def _message(self) -> bytes | None:
        """The next message with data, or ``None`` when the client is done."""
        message = bytearray()
        while not self._closed:
            head = await self._buffer.read_exactly(2)
            if head is None:
                return None
            final, opcode, size = head[0] & 0x80, head[0] & 0x0F, head[1] & 0x7F
            if size == 126:
                size = int.from_bytes(await self._more(2), "big")
            elif size == 127:
                size = int.from_bytes(await self._more(8), "big")
            if size + len(message) > MAX_MESSAGE_BYTES or not head[1] & 0x80:
                # Too much to keep, or a client that breaks the rule to mask its data.
                return None
            mask = await self._more(4)
            data = await self._more(size)
            data = bytes(byte ^ mask[index % 4] for index, byte in enumerate(data))
            if opcode == _CLOSE:
                return None
            if opcode == _PING:
                await self._stream.write(encode_frame(_PONG, data[:125]))
            elif opcode in (0, _TEXT, _BINARY):
                message += data
                if final:
                    return bytes(message)
        return None

    async def _more(self, size: int) -> bytes:
        data = await self._buffer.read_exactly(size) if size else b""
        if data is None:
            raise IncompleteMessageError("connection closed inside a frame")
        return data

    async def read(self, max_bytes: int = MAX_MESSAGE_BYTES) -> bytes:
        """What the client typed or sent next, or nothing once it has finished."""
        while not self._closed:
            try:
                message = await self._message()
            except IncompleteMessageError:
                message = None
            if message is None or message[:2] == bytes((_CLOSE_STREAM, _STDIN)):
                self._closed = True
            elif message[:1] == bytes((_STDIN,)) and len(message) > 1:
                return message[1:]
        return b""

    async def write(self, data: bytes) -> None:
        """Send output of the command."""
        if data:
            await self._stream.write(encode_frame(_BINARY, bytes((_STDOUT,)) + data))

    async def finish(self, status: int) -> None:
        """Send the exit status of the command and close the connection."""
        result: dict[str, object] = {"metadata": {}, "status": "Success"}
        if status:
            result = {
                "metadata": {},
                "status": "Failure",
                "message": f"command terminated with non-zero exit code: exit status {status}",
                "reason": "NonZeroExitCode",
                "details": {"causes": [{"reason": "ExitCode", "message": str(status)}]},
            }
        await self.report(result)

    async def report(self, result: dict[str, object]) -> None:
        text = bytes((_ERROR,)) + json.dumps(result).encode()
        await self._stream.write(encode_frame(_BINARY, text))
        await self._stream.write(encode_frame(_CLOSE, struct.pack(">H", 1000)))
