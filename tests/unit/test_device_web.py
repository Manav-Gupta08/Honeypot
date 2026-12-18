"""The parts of the device web interface honeypot that need no network."""

import base64
from collections import Counter

import pytest
from pydantic import ValidationError

from honeypot.deception.iot.web import exploits, pages, picture, rules
from honeypot.deception.iot.web.devices import DEVICES, NAS, ROUTER, Action
from honeypot.deception.iot.web.settings import DeviceKind, DeviceWebSettings
from honeypot.deception.web.http.server import HTTPRequest, split_target
from honeypot.plugins.base import InteractionLevel


def request(target: str, body: bytes = b"", **headers: str) -> HTTPRequest:
    path, query, absolute = split_target(target)
    return HTTPRequest(
        method="GET",
        target=target,
        path=path,
        query=query,
        http_version="1.1",
        headers=tuple(headers.items()),
        body=body,
        body_size=len(body),
        body_truncated=False,
        absolute_form=absolute,
    )


# Devices


def test_forms_and_pages_are_consistent() -> None:
    assert set(DEVICES) == set(DeviceKind)
    for device in DEVICES.values():
        paths = Counter(page.path for page in device.pages)
        paths.update(form.path for page in device.pages for form in page.forms)
        assert set(paths.values()) == {1}
        for page in device.pages:
            for form in page.forms:
                names = [field.name for field in form.fields]
                assert len(names) == len(set(names))
                assert (form.target in names) == (form.action is Action.PING)
                for field in form.fields:
                    assert not field.options or field.value in field.options


def test_devices_have_their_own_system() -> None:
    systems = {kind: DeviceWebSettings(device=kind).load_system_profile() for kind in DeviceKind}
    assert systems[DeviceKind.ROUTER].hostname == "gateway"
    assert systems[DeviceKind.CAMERA].hostname == "ipcam"
    assert len({system.definition.network.address for system in systems.values()}) == 3


def test_settings() -> None:
    assert DeviceWebSettings().interaction_level is InteractionLevel.SYSTEM
    assert DeviceWebSettings(vulnerable=False).interaction_level is InteractionLevel.APPLICATION
    for bad in ({"device": "toaster"}, {"product_name": "a\r\nb"}, {"system_profile": "none"}):
        with pytest.raises(ValidationError):
            DeviceWebSettings.model_validate(bad)


# Exploits


def test_harmless_requests_are_not_exploits() -> None:
    assert exploits.find_exploit(request("/"), {}) is None
    assert exploits.find_exploit(request("/GponForm/diag_Form"), {"dest_host": "192.0.2.1"}) is None
    assert exploits.find_exploit(request("/setup.cgi"), {"cmd": "id"}) is None
    assert exploits.find_exploit(request("/shell"), {}) is None
    assert exploits.find_exploit(request("/shell.html?id"), {}) is None
    plain = request("/HNAP1/", SOAPAction="http://purenetworks.com/HNAP1/GetDeviceSettings")
    assert exploits.find_exploit(plain, {}) is None
    assert (
        exploits.find_exploit(request("/SDK/webLanguage", b"<language>en</language>"), {}) is None
    )


def test_exploit_command_is_built_like_the_device_does() -> None:
    attempt = exploits.find_exploit(request("/gponform/diag_form/"), {"dest_host": "`id`"})
    assert attempt is not None
    assert attempt.command == "ping -c 4 `id`"
    login = {"username": "admin';id #"}
    attempt = exploits.find_exploit(request("/cgi-bin/weblogin.cgi"), login)
    assert attempt is not None
    assert attempt.command == "echo 'admin';id #'"
    # Braces in the injected text are not placeholders.
    attempt = exploits.find_exploit(request("/board.cgi"), {"cmd": "echo {value} ${IFS}"})
    assert attempt is not None
    assert attempt.command == "echo {value} ${IFS}"


def test_injected_text_is_shortened() -> None:
    attempt = exploits.find_exploit(request("/board.cgi"), {"cmd": "a" * 100_000})
    assert attempt is not None
    assert len(attempt.command) == exploits.MAX_COMMAND_CHARACTERS


@pytest.mark.parametrize("text", ["aWQ=", "aWQ", " aWQ= "])
def test_base64_command(text: str) -> None:
    attempt = exploits.find_exploit(request("/cgi-bin/nas_sharing.cgi"), {"system": text})
    assert attempt is not None
    assert attempt.value == "id"


def test_base64_command_with_plus_sign() -> None:
    command = "echo \u00fb\u00ef\u00be"
    text = base64.b64encode(command.encode()).decode().replace("+", " ")
    attempt = exploits.find_exploit(request("/cgi-bin/nas_sharing.cgi"), {"system": text})
    assert attempt is not None
    assert attempt.value == command
    broken = {"system": "%%%"}
    assert exploits.find_exploit(request("/cgi-bin/nas_sharing.cgi"), broken) is None


def test_login_bypass() -> None:
    assert exploits.bypasses_login({"auth": "YWRtaW46MTEK"})
    assert exploits.bypasses_login({"auth": "YWRtaW46"})
    for text in ("", "admin:11", "dXNlcjox", "YWRtaW4=", "A" * 5000):
        assert not exploits.bypasses_login({"auth": text})


# Rules


def test_dns_finding() -> None:
    known = frozenset({"192.0.2.1"})
    found = rules.dns_finding({"dnsPrimary": "198.51.100.1", "x": "198.51.100.2"}, known)
    assert found is not None
    assert found.evidence == "dnsPrimary=198.51.100.1"
    assert rules.dns_finding({"dns1": "192.0.2.1", "dnsDynamic": "0"}, known) is None


def test_passwords_may_contain_shell_syntax() -> None:
    page_form = ROUTER.form("/password.cgi")
    assert page_form is not None
    found = rules.form_finding(page_form[1], {"username": "admin", "new_password": "a;b|c"}, {}, "")
    assert found is not None
    assert (found.rule_id, found.evidence) == ("device-password-change", "admin:a;b|c")


# Pages


def test_placeholders_are_not_filled_in_saved_values() -> None:
    facts = {"gateway": "192.0.2.1"}
    page = NAS.page("/network.html")
    assert page is not None
    html = pages.render_page(
        NAS, "x", page, facts, {("/network.cgi", "dns1"): "{gateway}"}
    ).decode()
    assert 'name="dns1" value="{gateway}"' in html
    assert 'name="gateway" value="192.0.2.1"' in html


# Picture


def test_picture_is_a_well_formed_jpeg() -> None:
    data = picture.corridor()
    assert data.startswith(b"\xff\xd8\xff\xe0\x00\x10JFIF\x00")
    assert data.endswith(b"\xff\xd9")
    position, markers = 2, []
    while data[position + 1] != 0xDA:
        assert data[position] == 0xFF
        markers.append(data[position + 1])
        position += 2 + int.from_bytes(data[position + 2 : position + 4], "big")
    assert markers == [0xE0, 0xDB, 0xC0, 0xC4, 0xC4]
    scan = data[position + 10 : -2]
    assert b"\xff" not in scan.replace(b"\xff\x00", b"")
    assert picture.corridor() != data


def test_picture_bits() -> None:
    # One block of middle grey: "no difference" (00), "end of block" (0), filled with ones.
    assert picture.encode_blocks(1, 1, lambda column, row: 128)[-3:] == b"\x1f\xff\xd9"
    # 131 is 3 above grey: size 2 (011), value 3 (11), "end of block" (0).
    assert picture.encode_blocks(1, 1, lambda column, row: 131)[-3:] == b"\x7b\xff\xd9"
    # 125 is 3 below: size 2 (011), value 0 in one's complement (00), "end of block" (0).
    assert picture.encode_blocks(1, 1, lambda column, row: 125)[-3:] == b"\x63\xff\xd9"
