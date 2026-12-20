"""The simulated process: values that move with time and react to what is changed.

Every value is a function of the time and of the settings, so honeypots with the same
profile show the same readings at the same moment without sharing any state.
"""

import math
import struct
import time
import zlib
from collections.abc import Hashable, Mapping
from dataclasses import dataclass, field

from honeypot.deception.ics.profile import ENCODED_BYTES, Encoding, Point

_FORMATS = {"int16": ">h", "uint16": ">H", "int32": ">i", "uint32": ">I", "float32": ">f"}
_RANGES = {
    "int16": (-(2**15), 2**15 - 1),
    "uint16": (0, 2**16 - 1),
    "int32": (-(2**31), 2**31 - 1),
    "uint32": (0, 2**32 - 1),
}


class Process:
    """Computes the values of a profile's points."""

    def __init__(self, points: tuple[Point, ...]) -> None:
        self.points = points
        # Points with equal periods would otherwise move in step.
        self._phase = {
            point.name: zlib.crc32(point.name.encode()) % 6283 / 1000 for point in points
        }

    def values(
        self, changed: Mapping[str, float], *, running: bool = True, now: float | None = None
    ) -> dict[str, float]:
        """The value of every point. ``changed`` holds settings and switches that were set.

        While the device is not ``running``, its switches keep their values but have no
        effect, as the outputs of a stopped controller are off.
        """
        now = time.time() if now is None else now
        values = {
            point.name: changed.get(point.name, point.value)
            for point in self.points
            if point.is_writable
        }
        for point in self.points:
            if point.is_writable:
                continue
            if point.follows is not None and not (running and values[point.follows]):
                values[point.name] = 0.0
                continue
            level = point.value if point.tracks is None else values[point.tracks]
            if point.swing:
                angle = 2 * math.pi * now / point.period_seconds + self._phase[point.name]
                level += point.swing * (0.8 * math.sin(angle) + 0.2 * math.sin(angle * 7.3))
            values[point.name] = level
        return values


def encode(value: float, encoding: Encoding) -> bytes:
    """A number as a controller stores it, limited to what the type can hold."""
    if encoding == "bool":
        return bytes([1 if value else 0])
    if encoding == "float32":
        limit = 3.4028234e38
        return struct.pack(">f", value if math.isnan(value) else min(limit, max(-limit, value)))
    low, high = _RANGES[encoding]
    number = 0 if math.isnan(value) else round(min(high, max(low, value)))
    return struct.pack(_FORMATS[encoding], number)


def decode(data: bytes | bytearray, encoding: Encoding) -> float:
    """Read a stored number. What is not a finite number counts as zero."""
    if encoding == "bool":
        return float(data[0] != 0)
    (value,) = struct.unpack(_FORMATS[encoding], data)
    return float(value) if math.isfinite(value) else 0.0


@dataclass(frozen=True)
class Slot:
    """Where a point is stored in an area of a controller's memory."""

    point: Point
    offset: int
    encoding: Encoding
    bit: int | None = None
    scale: float = 1.0

    @property
    def size(self) -> int:
        return ENCODED_BYTES[self.encoding]

    @property
    def offsets(self) -> range:
        return range(self.offset, self.offset + self.size)

    def read(self, image: bytearray) -> float:
        if self.bit is not None:
            return float(image[self.offset] >> self.bit & 1)
        data = image[self.offset : self.offset + self.size]
        return decode(data, self.encoding) / self.scale

    def store(self, image: bytearray, value: float) -> None:
        if self.bit is not None:
            mask = 1 << self.bit
            image[self.offset] = image[self.offset] & ~mask | (mask if value else 0)
            return
        image[self.offset : self.offset + self.size] = encode(value * self.scale, self.encoding)


@dataclass
class MemoryState:
    """The bytes one source address wrote, by area and offset."""

    written: dict[Hashable, dict[int, int]] = field(default_factory=dict)
    running: bool = True


class Memory:
    """The memory areas of a controller, filled with the values of the process.

    Anything can be written. As on a controller that copies its measurements to memory
    in every cycle, a written measurement is replaced at once.
    """

    def __init__(
        self, process: Process, sizes: Mapping[Hashable, int], slots: Mapping[Hashable, list[Slot]]
    ) -> None:
        self.process = process
        self.sizes = dict(sizes)
        self.slots = {area: slots.get(area, []) for area in sizes}

    def _written(self, area: Hashable, state: MemoryState) -> bytearray:
        """An area with its settings and everything that was written, without measurements."""
        image = bytearray(self.sizes[area])
        for slot in self.slots[area]:
            if slot.point.is_writable:
                slot.store(image, slot.point.value)
        for offset, byte in state.written.get(area, {}).items():
            image[offset] = byte
        return image

    def values(self, state: MemoryState, *, now: float | None = None) -> dict[str, float]:
        """The value of every point, given what was written."""
        changed = {}
        for area, written in state.written.items():
            image = self._written(area, state)
            for slot in self.slots[area]:
                if slot.point.is_writable and not written.keys().isdisjoint(slot.offsets):
                    changed[slot.point.name] = slot.read(image)
        return self.process.values(changed, running=state.running, now=now)

    def read(self, area: Hashable, state: MemoryState, *, now: float | None = None) -> bytearray:
        """The current contents of an area."""
        image = self._written(area, state)
        values = self.values(state, now=now)
        for slot in self.slots[area]:
            if not slot.point.is_writable:
                slot.store(image, values[slot.point.name])
        return image

    def write(self, area: Hashable, offset: int, data: bytes, state: MemoryState) -> None:
        """Store bytes. The caller has checked that they fit the area."""
        written = state.written.setdefault(area, {})
        written.update(enumerate(data, start=offset))

    def points(self, area: Hashable, offset: int, size: int, bit: int | None = None) -> list[Point]:
        """The points stored in a range of bytes, or in one bit."""
        return [
            slot.point
            for slot in self.slots[area]
            if slot.offset < offset + size
            and offset < slot.offset + slot.size
            and (bit is None or slot.bit is None or slot.bit == bit)
        ]
