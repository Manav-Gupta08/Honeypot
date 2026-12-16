from ipaddress import IPv4Address
from uuid import UUID
from xml.etree import ElementTree

import pytest
from pydantic import ValidationError

from honeypot.deception.iot.upnp import soap, ssdp
from honeypot.deception.iot.upnp.device import (
    CONNECTION,
    GATEWAY_DEVICE,
    SERVICES,
    ActionError,
    Device,
    SourceState,
)
from honeypot.deception.iot.upnp.rules import (
    call_findings,
    foreign_callbacks,
    is_public,
    search_findings,
)
from honeypot.deception.iot.upnp.settings import PortMapping, UPnPSettings

ROUTER_ID = UUID("5f0e4a3c-1111-4222-8333-0123456789ff")
IP_CONNECTION = SERVICES[2]
MAPPING = {
    "NewRemoteHost": "",
    "NewExternalPort": "4444",
    "NewProtocol": "TCP",
    "NewInternalPort": "22",
    "NewInternalClient": "192.168.1.5",
    "NewEnabled": "1",
    "NewPortMappingDescription": "ssh",
    "NewLeaseDuration": "0",
}


class Clock:
    now = 1000.0

    def __call__(self) -> float:
        return self.now


def envelope(content: str) -> bytes:
    return (
        '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
        f"<s:Body>{content}</s:Body></s:Envelope>"
    ).encode()


def call(device: Device, state: SourceState, action: str, **arguments: str) -> dict[str, str]:
    return device.call(IP_CONNECTION, action, arguments, state)


def error_code(device: Device, state: SourceState, action: str, **arguments: str) -> int:
    with pytest.raises(ActionError) as error:
        call(device, state, action, **arguments)
    return error.value.code


def test_ssdp_requests() -> None:
    request = ssdp.parse_request(
        b"M-SEARCH * HTTP/1.1\r\nHost:239.255.255.250:1900\r\n"
        b'MAN: "ssdp:discover"\r\nst: x:y\r\n\r\n'
    )
    assert (request.method, request.path, request.http_version) == ("M-SEARCH", "*", "1.1")
    assert request.header("ST") == "x:y"
    assert request.header("Host") == "239.255.255.250:1900"
    # Scanners also send bare line feeds and leave out the empty line.
    assert ssdp.parse_request(b"M-SEARCH * HTTP/1.1\nST: a").header("st") == "a"


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\x00\x01\x02",
        b"M-SEARCH *",
        b"M-SEARCH * FTP/1.0\r\n\r\n",
        b"M-SEARCH * HTTP/1.1\r\nno header\r\n\r\n",
        b"M-SEARCH * HTTP/1.1\r\n" + b"a: b\r\n" * 101,
        b"M-SEARCH * HTTP/1.1\r\nST: " + b"a" * 9000,
    ],
)
def test_malformed_ssdp_is_refused(data: bytes) -> None:
    with pytest.raises(ssdp.SSDPError):
        ssdp.parse_request(data)


def test_ssdp_responses_are_told_apart() -> None:
    with pytest.raises(ssdp.SSDPResponseError):
        ssdp.parse_request(b"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\n\r\n")


def test_soap_calls() -> None:
    parsed = soap.parse_call(
        envelope(f'<u:Act xmlns:u="{CONNECTION}"><NewA> 1 &amp; 2 </NewA><NewB/></u:Act>')
    )
    assert parsed == soap.Call("Act", {"NewA": "1 & 2", "NewB": ""})


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"\xff\xfe<",
        b"<a>",
        b"<a/>",
        envelope(""),
        envelope("<a>" + "<b/>" * 33 + "</a>"),
        b'<!DOCTYPE a [<!ENTITY b "c">]>' + envelope("<a>&b;</a>"),
    ],
)
def test_bad_soap_is_refused(body: bytes) -> None:
    with pytest.raises(soap.SOAPError):
        soap.parse_call(body)


def test_soap_action_header() -> None:
    assert soap.header_action(f'"{CONNECTION}#AddPortMapping"') == (CONNECTION, "AddPortMapping")
    assert soap.header_action("AddPortMapping") is None
    assert soap.header_action('"urn:x#"') is None
    assert soap.header_action(None) is None


def test_answers_are_well_formed_and_escaped() -> None:
    root = ElementTree.fromstring(soap.result(CONNECTION, "Get", {"NewA": "<&>"}))  # noqa: S314
    assert root.findtext(".//NewA") == "<&>"
    root = ElementTree.fromstring(soap.fault(714))  # noqa: S314
    assert [item.text for item in root.iter() if item.tag.endswith("errorCode")] == ["714"]


def test_documents_describe_every_service() -> None:
    device = Device(UPnPSettings(friendly_name="A & B", uuid=ROUTER_ID))
    root = ElementTree.fromstring(device.documents["/rootDesc.xml"])  # noqa: S314
    space = "{urn:schemas-upnp-org:device-1-0}"
    assert root.findtext(f"{space}device/{space}friendlyName") == "A & B"
    # Each embedded device has a name of its own, also when the last digit overflows.
    names = [element.text for element in root.iter(f"{space}UDN")]
    assert names == [
        "uuid:5f0e4a3c-1111-4222-8333-0123456789ff",
        "uuid:5f0e4a3c-1111-4222-8333-012345678a00",
        "uuid:5f0e4a3c-1111-4222-8333-012345678a01",
    ]
    space = "{urn:schemas-upnp-org:service-1-0}"
    for service in SERVICES:
        scpd = ElementTree.fromstring(device.documents[service.description_path])  # noqa: S314
        actions = [item.findtext(f"{space}name") for item in scpd.iter(f"{space}action")]
        assert actions == list(service.actions)
        variables = {item.findtext(f"{space}name") for item in scpd.iter(f"{space}stateVariable")}
        related = {item.text for item in scpd.iter(f"{space}relatedStateVariable")}
        assert related == variables


def test_searches() -> None:
    device = Device(UPnPSettings(uuid=ROUTER_ID))
    everything = device.search("ssdp:all")
    assert len(everything) == 10
    assert everything[0] == ("upnp:rootdevice", f"uuid:{ROUTER_ID}::upnp:rootdevice")
    for target, unique in everything:
        assert device.search(target) == [(target, unique)]
    assert device.search(GATEWAY_DEVICE) == [
        (GATEWAY_DEVICE, f"uuid:{ROUTER_ID}::{GATEWAY_DEVICE}")
    ]
    assert device.search("urn:dial-multiscreen-org:service:dial:1") == []


def test_every_listed_action_is_answered_or_forbidden() -> None:
    forbidden = {
        "SetDefaultConnectionService",
        "SetConnectionType",
        "RequestConnection",
        "ForceTermination",
    }
    device = Device(UPnPSettings())
    arguments = {**MAPPING, "NewPortMappingIndex": "0", "NewConnectionType": "x"}
    arguments["NewDefaultConnectionService"] = "x"
    for service in SERVICES:
        for action, (_, outputs) in service.actions.items():
            state = device.new_state()
            state.mappings[(4444, "TCP")] = next(iter(state.mappings.values()))
            arguments["NewInternalClient"] = "192.168.1.64"
            if action in forbidden:
                with pytest.raises(ActionError, match="606"):
                    device.call(service, action, arguments, state)
            else:
                assert set(device.call(service, action, arguments, state)) == set(outputs)


def test_port_mappings() -> None:
    clock = Clock()
    device = Device(UPnPSettings(max_port_mappings=2), clock)
    state = device.new_state()
    assert call(device, state, "AddPortMapping", **MAPPING) == {}
    entry = call(device, state, "GetGenericPortMappingEntry", NewPortMappingIndex="2")
    assert entry == MAPPING
    assert error_code(device, state, "GetGenericPortMappingEntry", NewPortMappingIndex="3") == 713
    key = {"NewExternalPort": "4444", "NewProtocol": "tcp"}
    found = call(device, state, "GetSpecificPortMappingEntry", **key)
    assert found["NewInternalClient"] == "192.168.1.5"
    # The same client may change its mapping; another one may not take it over.
    call(device, state, "AddPortMapping", **{**MAPPING, "NewInternalPort": "23"})
    taken = {**MAPPING, "NewInternalClient": "192.168.1.6"}
    assert error_code(device, state, "AddPortMapping", **taken) == 718
    leased = {**MAPPING, "NewExternalPort": "5555", "NewLeaseDuration": "60"}
    call(device, state, "AddPortMapping", **leased)
    assert error_code(device, state, "AddPortMapping", **{**MAPPING, "NewExternalPort": "1"}) == 728
    clock.now += 20
    lease = {"NewExternalPort": "5555", "NewProtocol": "TCP"}
    assert call(device, state, "GetSpecificPortMappingEntry", **lease)["NewLeaseDuration"] == "40"
    clock.now += 41
    assert error_code(device, state, "GetSpecificPortMappingEntry", **lease) == 714
    call(device, state, "DeletePortMapping", **key)
    assert error_code(device, state, "DeletePortMapping", **key) == 714
    # A state of its own for every source.
    assert len(device.new_state().mappings) == 2


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"NewExternalPort": "0"}, 716),
        ({"NewExternalPort": "65536"}, 402),
        ({"NewExternalPort": "-1"}, 402),
        ({"NewExternalPort": "9" * 5000}, 402),
        ({"NewInternalPort": "0"}, 402),
        ({"NewProtocol": "ICMP"}, 402),
        ({"NewInternalClient": "printer.local"}, 402),
        ({"NewInternalClient": "`reboot`"}, 402),
        ({"NewLeaseDuration": "x"}, 402),
        ({"NewRemoteHost": "a" * 257}, 402),
    ],
)
def test_bad_port_mappings_are_refused(changes: dict[str, str], code: int) -> None:
    device = Device(UPnPSettings())
    assert (
        error_code(device, device.new_state(), "AddPortMapping", **{**MAPPING, **changes}) == code
    )


def test_other_action_errors() -> None:
    device = Device(UPnPSettings())
    state = device.new_state()
    assert error_code(device, state, "Reboot") == 401
    assert error_code(device, state, "AddPortMapping") == 402
    assert error_code(device, state, "ForceTermination") == 606


def test_uptime_grows() -> None:
    clock = Clock()
    device = Device(UPnPSettings(external_address=IPv4Address("198.51.100.9")), clock)
    state = device.new_state()
    clock.now += 5
    assert call(device, state, "GetStatusInfo")["NewUptime"] == "1664225"
    answer = call(device, state, "GetExternalIPAddress")
    assert answer == {"NewExternalIPAddress": "198.51.100.9"}


@pytest.mark.parametrize(
    ("address", "public"),
    [
        ("192.168.1.5", False),
        ("172.31.0.1", False),
        ("127.0.0.1", False),
        ("172.32.0.1", True),
        ("203.0.113.9", True),
        ("example.com", False),
        ("", False),
    ],
)
def test_public_addresses(address: str, public: bool) -> None:
    assert is_public(address) is public


def test_call_findings() -> None:
    def ids(action: str, **arguments: str) -> list[str]:
        return [finding.rule_id for finding in call_findings(action, arguments)]

    assert ids("AddPortMapping", **MAPPING) == ["upnp-port-mapping"]
    assert ids("AddPortMapping", **{**MAPPING, "NewInternalClient": "203.0.113.9"}) == [
        "upnp-proxy-mapping"
    ]
    assert ids("AddPortMapping", **{**MAPPING, "NewInternalClient": "`cd /tmp;ls`"}) == [
        "upnp-port-mapping",
        "upnp-command-injection",
    ]
    # Descriptions are free text, so only command substitution counts there.
    assert ids("X", NewPortMappingDescription="a; b | c") == []
    assert ids("X", NewPortMappingDescription="$(reboot)") == ["upnp-command-injection"]
    assert ids("GetExternalIPAddress") == []


def test_search_findings() -> None:
    def ids(target: str) -> list[str]:
        return [finding.rule_id for finding in search_findings(target)]

    assert ids("ssdp:all") == []
    assert ids(GATEWAY_DEVICE) == []
    assert ids("uuid:schemas:device:" + "A" * 200) == ["ssdp-long-search-target"]
    assert ids("urn:device:1;telnetd") == ["ssdp-command-injection"]


def test_foreign_callbacks() -> None:
    def foreign(header: str) -> list[str]:
        return foreign_callbacks(header, "192.0.2.1")

    assert foreign("<http://192.0.2.1:80/a>") == []
    assert foreign("<http://192.0.2.1/a><http://203.0.113.9/b>") == ["http://203.0.113.9/b"]
    assert foreign("<http://192.0.2.1@203.0.113.9/>") == ["http://192.0.2.1@203.0.113.9/"]
    assert foreign("<http://[>") == ["http://["]
    assert foreign("") == []


@pytest.mark.parametrize(
    "settings",
    [
        {"server": "a\r\nb"},
        {"friendly_name": ""},
        {"uuid": "x"},
        {
            "port_mappings": [
                PortMapping(
                    external_port=1, internal_client=IPv4Address("10.0.0.1"), internal_port=1
                )
            ]
            * 2
        },
    ],
)
def test_bad_settings_are_refused(settings: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        UPnPSettings.model_validate(settings)
