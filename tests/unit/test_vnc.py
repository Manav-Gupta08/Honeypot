import pytest
from pydantic import ValidationError

from honeypot.deception.auth import CredentialRule
from honeypot.deception.remote.vnc.rfb import (
    SERVER_PIXEL_FORMAT,
    Keyboard,
    PixelFormat,
    candidates,
    des_key,
    effective_minor,
    john_hash,
    key_text,
    parse_version,
    password_allowed,
    recover_password,
    vnc_response,
)
from honeypot.deception.remote.vnc.settings import VNCSettings

CHALLENGE = bytes(range(16))


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (b"RFB 003.008\n", (3, 8)),
        (b"RFB 003.889\n", (3, 889)),
        (b"RFB 004.001\n", (4, 1)),
        (b"RFB 003.8\n\n\n", None),
        (b"RFB 003.008\r", None),
        (b"SSH-2.0-x\r\n", None),
        (b"RFB 003.008\nX", None),
    ],
)
def test_versions_are_parsed(line: bytes, expected: tuple[int, int] | None) -> None:
    assert parse_version(line) == expected


@pytest.mark.parametrize(
    ("server", "client", "expected"),
    [
        (8, (3, 8), 8),
        (8, (3, 7), 7),
        (8, (3, 3), 3),
        (8, (3, 5), 3),
        (8, (3, 889), 8),
        (8, (4, 0), 8),
        (7, (3, 8), 7),
        (3, (3, 8), 3),
    ],
)
def test_effective_version(server: int, client: tuple[int, int], expected: int) -> None:
    assert effective_minor(server, client) == expected


def test_key_bits_are_reversed_and_padded() -> None:
    assert des_key("a") == b"\x86" + bytes(7)
    assert des_key("abcdefghij") == des_key("abcdefgh")
    assert des_key("ünïcode") is not None
    assert des_key("密码") is None
    assert vnc_response("密码", CHALLENGE) is None


def test_only_eight_characters_count() -> None:
    assert vnc_response("password", CHALLENGE) == vnc_response("password123", CHALLENGE)
    assert vnc_response("password", CHALLENGE) != vnc_response("Password", CHALLENGE)
    assert vnc_response("password", CHALLENGE) != vnc_response("password", bytes(16))


def test_passwords_are_recovered_from_rules_and_common_ones() -> None:
    rules = (CredentialRule(username="*", password="LongSecret99"),)
    assert candidates(rules)[0] == "LongSecr"
    assert len(candidates(rules)) == len(set(candidates(rules)))
    answer = vnc_response("LongSecret99", CHALLENGE) or b""
    assert recover_password(rules, CHALLENGE, answer) == "LongSecr"
    common = vnc_response("123456", CHALLENGE) or b""
    assert recover_password((), CHALLENGE, common) == "123456"
    assert recover_password((), CHALLENGE, bytes(16)) is None


def test_first_matching_rule_decides() -> None:
    rules = (
        CredentialRule(username="*", password="blocked", allow=False),
        CredentialRule(username="ignored", password="LongSecret99"),
        CredentialRule(username="*"),
    )
    assert not password_allowed(rules, "blocked")
    assert password_allowed(rules, "LongSecr")
    assert password_allowed(rules, None)
    assert not password_allowed(rules[:2], None)
    assert not password_allowed((), "anything")


def test_hash_is_in_john_format() -> None:
    assert john_hash(b"\xab" * 16, b"\x01" * 16) == f"$vnc$*{'AB' * 16}*{'01' * 16}"


def test_server_pixel_format_round_trips() -> None:
    packed = SERVER_PIXEL_FORMAT.pack()
    assert len(packed) == 16
    assert PixelFormat.unpack(packed) == SERVER_PIXEL_FORMAT
    assert SERVER_PIXEL_FORMAT.problem is None
    assert SERVER_PIXEL_FORMAT.pixel((0x2C, 0x00, 0x1E)) == bytes([0x1E, 0x00, 0x2C, 0x00])


def test_pixels_follow_the_clients_format() -> None:
    rgb565 = PixelFormat(16, 16, True, True, 31, 63, 31, 11, 5, 0)
    assert rgb565.pixel((255, 255, 255)) == b"\xff\xff"
    assert rgb565.pixel((255, 0, 0)) == b"\xf8\x00"
    bgr233 = PixelFormat(8, 8, False, True, 7, 7, 3, 0, 3, 6)
    assert bgr233.pixel((255, 0, 255)) == bytes([0b11000111])


@pytest.mark.parametrize(
    ("pixel_format", "problem"),
    [
        (PixelFormat(24, 24, False, True, 255, 255, 255, 16, 8, 0), "24 bits per pixel"),
        (PixelFormat(8, 8, False, False, 0, 0, 0, 0, 0, 0), "colour map"),
        (PixelFormat(16, 16, False, True, 31, 63, 31, 16, 5, 0), "shift outside the pixel"),
    ],
)
def test_formats_the_honeypot_cannot_draw(pixel_format: PixelFormat, problem: str) -> None:
    assert pixel_format.problem == problem


@pytest.mark.parametrize(
    ("keysym", "text"),
    [
        (ord("a"), "a"),
        (0xE9, "é"),
        (0x010020AC, "€"),
        (0x0100D800, None),
        (0xFFBE, "<F1>"),
        (0xFFC9, "<F12>"),
        (0xFF1B, "<Esc>"),
        (0xFFE1, None),
        (0xFF61, "<0xff61>"),
    ],
)
def test_key_text(keysym: int, text: str | None) -> None:
    assert key_text(keysym) == text


def press(keyboard: Keyboard, *keysyms: int) -> list[str]:
    lines = []
    for keysym in keysyms:
        for down in (True, False):
            line = keyboard.event(keysym, down)
            if line is not None:
                lines.append(line)
    return lines


def test_keyboard_builds_lines() -> None:
    keyboard = Keyboard()
    typed = [ord(c) for c in "lss"] + [0xFF08, 0xFF0D] + [ord(c) for c in "id"] + [0xFF8D]
    assert press(keyboard, *typed) == ["ls", "id"]
    assert press(keyboard, 0xFF0D) == []
    assert press(keyboard, 0xFF08, ord("x")) == []
    assert keyboard.flush() == "x"
    assert keyboard.flush() is None


def test_keyboard_marks_shortcuts() -> None:
    keyboard = Keyboard()
    keyboard.event(0xFFE3, True)
    keyboard.event(ord("c"), True)
    keyboard.event(0xFFE9, True)
    keyboard.event(0xFFBE, True)
    keyboard.event(0xFFE3, False)
    keyboard.event(0xFFE9, False)
    keyboard.event(ord("c"), True)
    assert keyboard.flush() == "<Ctrl+c><Ctrl+Alt+F1>c"


def test_keyboard_lines_are_bounded() -> None:
    keyboard = Keyboard()
    lines = press(keyboard, *[ord("a")] * 1500)
    assert lines == ["a" * 1024]
    assert keyboard.flush() == "a" * 476


def test_settings() -> None:
    assert VNCSettings(background="#2C001E").background_rgb == (0x2C, 0x00, 0x1E)
    for fields in (
        {"version": "3.5"},
        {"authentication": "tight"},
        {"desktop_name": ""},
        {"desktop_name": "tab\there"},
        {"width": 10_000},
        {"background": "red"},
    ):
        with pytest.raises(ValidationError):
            VNCSettings.model_validate(fields)
