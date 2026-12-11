"""The parts of the RFB (VNC) protocol the honeypot needs.

VNC authentication encrypts a random challenge with DES, using the first eight
characters of the password as the key. The honeypot never learns the password: it
checks the answer against candidate passwords and records it in the format of John
the Ripper's ``vnc`` mode.
"""

import re
import struct
from dataclasses import dataclass

from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, modes

from honeypot.deception.auth import WILDCARD, CredentialRule
from honeypot.deception.database.common import COMMON_PASSWORDS

SECURITY_NONE = 1
SECURITY_VNC = 2
SECURITY_TYPE_NAMES = {
    0: "invalid",
    1: "None",
    2: "VNC authentication",
    5: "RA2",
    6: "RA2ne",
    16: "Tight",
    17: "Ultra",
    18: "TLS",
    19: "VeNCrypt",
    20: "SASL",
    30: "Apple Remote Desktop",
}
_VERSION = re.compile(rb"^RFB (\d{3})\.(\d{3})\n$")
PASSWORD_LENGTH = 8
"""VNC authentication uses only this many characters of a password."""


def parse_version(line: bytes) -> tuple[int, int] | None:
    """The major and minor version of a 12-byte ``RFB xxx.yyy`` line."""
    match = _VERSION.match(line)
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2))


def effective_minor(server_minor: int, client: tuple[int, int]) -> int:
    """The protocol both sides speak: 3, 7 or 8, as RFC 6143 section 7.1.1 says.

    Versions other than 3.3, 3.7 and 3.8 are read as 3.3, except later ones such as
    Apple's 3.889, which are read as 3.8.
    """
    major, minor = client
    if major > 3 or minor >= 8:
        client_minor = 8
    elif minor == 7:
        client_minor = 7
    else:
        client_minor = 3
    return min(server_minor, client_minor)


def des_key(password: str) -> bytes | None:
    """The DES key for a password, or ``None`` if it has characters VNC cannot send."""
    try:
        raw = password[:PASSWORD_LENGTH].encode("latin-1")
    except UnicodeEncodeError:
        return None
    # VNC reverses the bits of each key byte, a quirk of the original implementation.
    return bytes(int(f"{byte:08b}"[::-1], 2) for byte in raw.ljust(PASSWORD_LENGTH, b"\x00"))


def vnc_response(password: str, challenge: bytes) -> bytes | None:
    """What a client sends for ``password`` and a 16-byte ``challenge``."""
    key = des_key(password)
    if key is None:
        return None
    # Three copies of one key make single DES, which the library offers only this way.
    # VNC authentication is defined with DES in ECB mode.
    encryptor = Cipher(TripleDES(key * 3), modes.ECB()).encryptor()  # noqa: S305
    return encryptor.update(challenge) + encryptor.finalize()


def candidates(rules: tuple[CredentialRule, ...]) -> list[str]:
    """Passwords to check an answer against, cut to the length VNC uses."""
    passwords = [rule.password for rule in rules if rule.password != WILDCARD]
    passwords.extend(COMMON_PASSWORDS)
    return list(dict.fromkeys(password[:PASSWORD_LENGTH] for password in passwords))


def recover_password(
    rules: tuple[CredentialRule, ...], challenge: bytes, answer: bytes
) -> str | None:
    for candidate in candidates(rules):
        if vnc_response(candidate, challenge) == answer:
            return candidate
    return None


def password_allowed(rules: tuple[CredentialRule, ...], password: str | None) -> bool:
    """Whether the first rule matching ``password`` allows it; usernames are ignored."""
    for rule in rules:
        if rule.password == WILDCARD:
            return rule.allow
        if password is not None and rule.password[:PASSWORD_LENGTH] == password:
            return rule.allow
    return False


def john_hash(challenge: bytes, answer: bytes) -> str:
    """The challenge and answer as John the Ripper's ``vnc`` format reads them."""
    return f"$vnc$*{challenge.hex().upper()}*{answer.hex().upper()}"


# Pixels


@dataclass(frozen=True)
class PixelFormat:
    bits_per_pixel: int
    depth: int
    big_endian: bool
    true_colour: bool
    red_max: int
    green_max: int
    blue_max: int
    red_shift: int
    green_shift: int
    blue_shift: int

    STRUCT = struct.Struct(">BBBBHHHBBB3x")

    def pack(self) -> bytes:
        return self.STRUCT.pack(
            self.bits_per_pixel,
            self.depth,
            int(self.big_endian),
            int(self.true_colour),
            self.red_max,
            self.green_max,
            self.blue_max,
            self.red_shift,
            self.green_shift,
            self.blue_shift,
        )

    @classmethod
    def unpack(cls, data: bytes) -> "PixelFormat":
        fields = cls.STRUCT.unpack(data)
        return cls(
            fields[0],
            fields[1],
            bool(fields[2]),
            bool(fields[3]),
            *fields[4:],
        )

    @property
    def problem(self) -> str | None:
        """Why the honeypot cannot draw in this format, if it cannot."""
        if self.bits_per_pixel not in (8, 16, 32):
            return f"{self.bits_per_pixel} bits per pixel"
        if not self.true_colour:
            return "colour map"
        shifts = (self.red_shift, self.green_shift, self.blue_shift)
        if any(shift >= self.bits_per_pixel for shift in shifts):
            return "shift outside the pixel"
        return None

    def pixel(self, rgb: tuple[int, int, int]) -> bytes:
        red, green, blue = rgb
        value = (
            (red * self.red_max // 255) << self.red_shift
            | (green * self.green_max // 255) << self.green_shift
            | (blue * self.blue_max // 255) << self.blue_shift
        )
        size = self.bits_per_pixel // 8
        value &= (1 << (8 * size)) - 1
        return value.to_bytes(size, "big" if self.big_endian else "little")


SERVER_PIXEL_FORMAT = PixelFormat(32, 24, False, True, 255, 255, 255, 16, 8, 0)


# Keys

_NAMED_KEYS = {
    0xFF09: "\t",
    0xFF1B: "<Esc>",
    0xFF50: "<Home>",
    0xFF51: "<Left>",
    0xFF52: "<Up>",
    0xFF53: "<Right>",
    0xFF54: "<Down>",
    0xFF55: "<PageUp>",
    0xFF56: "<PageDown>",
    0xFF57: "<End>",
    0xFF63: "<Insert>",
    0xFFFF: "<Delete>",
    0xFFEB: "<Super>",
    0xFFEC: "<Super>",
}
_RETURN = frozenset({0xFF0D, 0xFF8D})
_BACKSPACE = 0xFF08
_CONTROL = frozenset({0xFFE3, 0xFFE4})
_ALT = frozenset({0xFFE9, 0xFFEA, 0xFFE7, 0xFFE8})
_MODIFIERS = frozenset({0xFFE1, 0xFFE2, 0xFFE5, 0xFFE6, 0xFFED, 0xFFEE}) | _CONTROL | _ALT
MAX_LINE = 1024


def key_text(keysym: int) -> str | None:
    """The text a key press stands for, or ``None`` for keys that are not recorded."""
    if 0x20 <= keysym <= 0x7E or 0xA0 <= keysym <= 0xFF:
        return chr(keysym)
    if 0x01000100 <= keysym <= 0x0110FFFF:
        code = keysym - 0x01000000
        return None if 0xD800 <= code <= 0xDFFF else chr(code)
    if 0xFFBE <= keysym <= 0xFFE0:
        return f"<F{keysym - 0xFFBE + 1}>"
    named = _NAMED_KEYS.get(keysym)
    if named is not None:
        return named
    if keysym in _MODIFIERS:
        return None
    return f"<{keysym:#x}>"


class Keyboard:
    """Turns key events into the lines a client typed."""

    def __init__(self) -> None:
        self._line: list[str] = []
        self._control = False
        self._alt = False

    def event(self, keysym: int, down: bool) -> str | None:
        """Take one key event; return a completed line, if this ended one."""
        if keysym in _CONTROL:
            self._control = down
            return None
        if keysym in _ALT:
            self._alt = down
            return None
        if not down:
            return None
        if keysym in _RETURN:
            return self.flush()
        if keysym == _BACKSPACE:
            if self._line:
                self._line.pop()
            return None
        text = key_text(keysym)
        if text is None:
            return None
        if self._control or self._alt:
            prefix = ("Ctrl+" if self._control else "") + ("Alt+" if self._alt else "")
            text = f"<{prefix}{text.strip('<>')}>"
        self._line.append(text)
        if len(self._line) >= MAX_LINE:
            return self.flush()
        return None

    def flush(self) -> str | None:
        """The text typed since the last line, if any."""
        if not self._line:
            return None
        line = "".join(self._line)
        self._line.clear()
        return line
