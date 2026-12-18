"""The camera's picture: a dim corridor, drawn and encoded as a JPEG in code.

Every 8 by 8 block has one grey value, so only the first coefficient of each block is
encoded. That is a valid baseline JPEG and needs no image library.
"""

import secrets
import struct
from collections.abc import Callable

WIDTH = 640
HEIGHT = 480
_BLOCK = 8
# The standard Huffman table for the first coefficients: codes per length, then symbols.
_DC_COUNTS = (0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0)
_DC_SYMBOLS = tuple(range(12))
# The other coefficients are always zero, so one symbol, "end of block", is enough.
_AC_COUNTS = (1, *(0,) * 15)


def _codes() -> dict[int, tuple[int, int]]:
    """Map each symbol to its code and the length of the code."""
    codes = {}
    code = 0
    symbols = iter(_DC_SYMBOLS)
    for length, count in enumerate(_DC_COUNTS, start=1):
        for _ in range(count):
            codes[next(symbols)] = (code, length)
            code += 1
        code <<= 1
    return codes


def _segment(marker: int, payload: bytes) -> bytes:
    return struct.pack(">BBH", 0xFF, marker, len(payload) + 2) + payload


def encode_blocks(columns: int, rows: int, brightness: Callable[[int, int], int]) -> bytes:
    """A grey JPEG whose block at ``(column, row)`` has the given brightness, 0 to 255."""
    codes = _codes()
    bits = 0
    length = 0
    previous = 0
    for row in range(rows):
        for column in range(columns):
            level = min(255, max(0, brightness(column, row))) - 128
            difference, previous = level - previous, level
            size = abs(difference).bit_length()
            code, code_length = codes[size]
            value = difference if difference >= 0 else difference + (1 << size) - 1
            # The last bit is the code of "end of block".
            bits = (((bits << code_length | code) << size) | value) << 1
            length += code_length + size + 1
    padding = -length % 8
    scan = ((bits << padding) | ((1 << padding) - 1)).to_bytes((length + padding) // 8, "big")
    return b"".join(
        (
            b"\xff\xd8",
            _segment(0xE0, b"JFIF\x00" + struct.pack(">HBHHBB", 0x0101, 0, 1, 1, 0, 0)),
            _segment(0xDB, b"\x00" + bytes([8]) + bytes([1]) * 63),
            _segment(
                0xC0, struct.pack(">BHHBBBB", 8, rows * _BLOCK, columns * _BLOCK, 1, 1, 17, 0)
            ),
            _segment(0xC4, b"\x00" + bytes(_DC_COUNTS) + bytes(_DC_SYMBOLS)),
            _segment(0xC4, b"\x10" + bytes(_AC_COUNTS) + b"\x00"),
            _segment(0xDA, bytes([1, 1, 0, 0, 63, 0])),
            scan.replace(b"\xff", b"\xff\x00"),
            b"\xff\xd9",
        )
    )


def corridor() -> bytes:
    """One frame: floor, walls and a door at the end, with the noise of a night picture."""
    columns, rows = WIDTH // _BLOCK, HEIGHT // _BLOCK
    middle, horizon = columns / 2, rows * 0.42

    def brightness(column: int, row: int) -> int:
        across, down = abs(column - middle) / middle, (row - horizon) / rows
        depth = max(across, abs(down) * 1.7)
        level: float
        if depth < 0.16:
            level = 42 if abs(column - middle) < 5 else 88
        elif abs(down) * 1.7 > across:
            level = 60 + 90 * depth if down > 0 else 50 + 40 * depth
        else:
            level = 74 + 60 * depth
        if row < horizon and abs(column - middle) < 3 + 6 * depth and 0.3 < depth < 0.6:
            level = 205
        return int(level) + secrets.randbelow(9) - 4

    return encode_blocks(columns, rows, brightness)
