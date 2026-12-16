"""The decoy router: an Internet Gateway Device whose port mappings lead nowhere."""

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from ipaddress import IPv4Address
from uuid import UUID, uuid4
from xml.sax.saxutils import escape

from honeypot.deception.iot.upnp.settings import UPnPSettings

UPTIME_AT_START = 1_664_220
"""How long the router claims to have run when the honeypot starts: about 19 days."""
DESCRIPTION_PATH = "/rootDesc.xml"
MAX_TEXT = 256
MAX_LEASE = 604_800

FORWARDING = "urn:schemas-upnp-org:service:Layer3Forwarding:1"
COMMON = "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1"
CONNECTION = "urn:schemas-upnp-org:service:WANIPConnection:1"
GATEWAY_DEVICE = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
WAN_DEVICE = "urn:schemas-upnp-org:device:WANDevice:1"
CONNECTION_DEVICE = "urn:schemas-upnp-org:device:WANConnectionDevice:1"

_MAPPING_KEY = ("NewRemoteHost", "NewExternalPort", "NewProtocol")
_MAPPING_TARGET = (
    "NewInternalPort",
    "NewInternalClient",
    "NewEnabled",
    "NewPortMappingDescription",
    "NewLeaseDuration",
)


class ActionError(Exception):
    """An action that fails with a UPnP error code."""

    def __init__(self, code: int) -> None:
        super().__init__(str(code))
        self.code = code


@dataclass(frozen=True)
class Service:
    type: str
    id: str
    name: str
    """Used in the service's URLs."""
    actions: dict[str, tuple[tuple[str, ...], tuple[str, ...]]]
    """Input and output arguments by action."""

    @property
    def description_path(self) -> str:
        return f"/{self.name}.xml"

    @property
    def control_path(self) -> str:
        return f"/ctl/{self.name}"

    @property
    def event_path(self) -> str:
        return f"/evt/{self.name}"


SERVICES = (
    Service(
        FORWARDING,
        "urn:upnp-org:serviceId:L3Forwarding1",
        "L3F",
        {
            "SetDefaultConnectionService": (("NewDefaultConnectionService",), ()),
            "GetDefaultConnectionService": ((), ("NewDefaultConnectionService",)),
        },
    ),
    Service(
        COMMON,
        "urn:upnp-org:serviceId:WANCommonIFC1",
        "CmnIfCfg",
        {
            "GetCommonLinkProperties": (
                (),
                (
                    "NewWANAccessType",
                    "NewLayer1UpstreamMaxBitRate",
                    "NewLayer1DownstreamMaxBitRate",
                    "NewPhysicalLinkStatus",
                ),
            ),
            "GetTotalBytesSent": ((), ("NewTotalBytesSent",)),
            "GetTotalBytesReceived": ((), ("NewTotalBytesReceived",)),
            "GetTotalPacketsSent": ((), ("NewTotalPacketsSent",)),
            "GetTotalPacketsReceived": ((), ("NewTotalPacketsReceived",)),
        },
    ),
    Service(
        CONNECTION,
        "urn:upnp-org:serviceId:WANIPConn1",
        "IPConn",
        {
            "SetConnectionType": (("NewConnectionType",), ()),
            "GetConnectionTypeInfo": ((), ("NewConnectionType", "NewPossibleConnectionTypes")),
            "RequestConnection": ((), ()),
            "ForceTermination": ((), ()),
            "GetStatusInfo": (
                (),
                ("NewConnectionStatus", "NewLastConnectionError", "NewUptime"),
            ),
            "GetNATRSIPStatus": ((), ("NewRSIPAvailable", "NewNATEnabled")),
            "GetGenericPortMappingEntry": (
                ("NewPortMappingIndex",),
                (*_MAPPING_KEY, *_MAPPING_TARGET),
            ),
            "GetSpecificPortMappingEntry": (_MAPPING_KEY, _MAPPING_TARGET),
            "AddPortMapping": ((*_MAPPING_KEY, *_MAPPING_TARGET), ()),
            "DeletePortMapping": (_MAPPING_KEY, ()),
            "GetExternalIPAddress": ((), ("NewExternalIPAddress",)),
        },
    ),
)
_FORBIDDEN = frozenset(
    {
        "SetDefaultConnectionService",
        "SetConnectionType",
        "RequestConnection",
        "ForceTermination",
    }
)

_VARIABLES = {
    "NewProtocol": "PortMappingProtocol",
    "NewEnabled": "PortMappingEnabled",
    "NewLeaseDuration": "PortMappingLeaseDuration",
    "NewPortMappingIndex": "PortMappingNumberOfEntries",
}
_TYPES = {
    "ExternalPort": "ui2",
    "InternalPort": "ui2",
    "PortMappingNumberOfEntries": "ui2",
    "PortMappingLeaseDuration": "ui4",
    "Uptime": "ui4",
    "Layer1UpstreamMaxBitRate": "ui4",
    "Layer1DownstreamMaxBitRate": "ui4",
    "TotalBytesSent": "ui4",
    "TotalBytesReceived": "ui4",
    "TotalPacketsSent": "ui4",
    "TotalPacketsReceived": "ui4",
    "PortMappingEnabled": "boolean",
    "RSIPAvailable": "boolean",
    "NATEnabled": "boolean",
}


@dataclass(frozen=True)
class Mapping:
    remote_host: str
    external_port: int
    protocol: str
    internal_port: int
    internal_client: str
    enabled: bool
    description: str
    expires: float | None = None
    """When a mapping with a lease ends, on the monotonic clock."""


@dataclass
class SourceState:
    """The port mappings as one source address sees them."""

    mappings: dict[tuple[int, str], Mapping]
    added: set[tuple[int, str]] = field(default_factory=set)

    def expire(self, now: float) -> None:
        for key, mapping in list(self.mappings.items()):
            if mapping.expires is not None and mapping.expires <= now:
                self.remove(key)

    def remove(self, key: tuple[int, str]) -> None:
        del self.mappings[key]
        self.added.discard(key)


def _number(text: str, low: int, high: int) -> int:
    if not (text.isascii() and text.isdigit() and len(text) <= 10):
        raise ActionError(402)
    value = int(text)
    if not low <= value <= high:
        raise ActionError(402)
    return value


def _mapping_key(arguments: dict[str, str]) -> tuple[int, str]:
    protocol = arguments["NewProtocol"].upper()
    if protocol not in ("TCP", "UDP"):
        raise ActionError(402)
    return _number(arguments["NewExternalPort"], 0, 65_535), protocol


class Device:
    """What the router describes about itself and how it answers actions."""

    def __init__(self, settings: UPnPSettings, clock: Callable[[], float] = time.monotonic) -> None:
        self.settings = settings
        self._clock = clock
        self._start_time = clock()
        base = settings.uuid or uuid4()
        # Each embedded device has a name of its own, counted up from the router's.
        self.names = [f"uuid:{UUID(int=(base.int + step) % 2**128)}" for step in range(3)]
        self.documents = {DESCRIPTION_PATH: self._description()}
        for service in SERVICES:
            self.documents[service.description_path] = _service_description(service)

    def new_state(self) -> SourceState:
        return SourceState(
            {
                (mapping.external_port, mapping.protocol): Mapping(
                    "",
                    mapping.external_port,
                    mapping.protocol,
                    mapping.internal_port,
                    str(mapping.internal_client),
                    True,
                    mapping.description,
                )
                for mapping in self.settings.port_mappings
            }
        )

    # Discovery

    def search(self, target: str) -> list[tuple[str, str]]:
        """The search targets and unique names that answer a search."""
        root, wan, connection = self.names
        found = [
            ("upnp:rootdevice", root),
            (GATEWAY_DEVICE, root),
            (WAN_DEVICE, wan),
            (CONNECTION_DEVICE, connection),
            (FORWARDING, root),
            (COMMON, wan),
            (CONNECTION, connection),
        ]
        targets = [(name, f"{owner}::{name}") for name, owner in found]
        targets += [(name, name) for name in self.names]
        if target == "ssdp:all":
            return targets
        return [(name, unique) for name, unique in targets if name == target]

    # Description

    def _description(self) -> bytes:
        settings = self.settings
        root, wan, connection = self.names
        details = (
            f"<manufacturer>{escape(settings.manufacturer)}</manufacturer>"
            f"<modelDescription>{escape(settings.model_name)}</modelDescription>"
            f"<modelName>{escape(settings.model_name)}</modelName>"
            f"<modelNumber>{escape(settings.model_number)}</modelNumber>"
            f"<serialNumber>{escape(settings.serial_number)}</serialNumber>"
        )
        forwarding, common, ip_connection = SERVICES
        connection_device = _device(
            CONNECTION_DEVICE, "WANConnectionDevice", details, connection, ip_connection
        )
        wan_device = _device(WAN_DEVICE, "WANDevice", details, wan, common, connection_device)
        router = _device(
            GATEWAY_DEVICE,
            escape(settings.friendly_name),
            details,
            root,
            forwarding,
            wan_device,
            f"<presentationURL>http://{settings.advertised_address}/</presentationURL>",
        )
        return (
            '<?xml version="1.0"?>\r\n'
            '<root xmlns="urn:schemas-upnp-org:device-1-0">'
            "<specVersion><major>1</major><minor>0</minor></specVersion>"
            f"{router}</root>\r\n"
        ).encode()

    # Control

    def call(
        self, service: Service, action: str, arguments: dict[str, str], state: SourceState
    ) -> dict[str, str]:
        """Answer an action, or raise :class:`ActionError`."""
        signature = service.actions.get(action)
        if signature is None:
            raise ActionError(401)
        if action in _FORBIDDEN:
            raise ActionError(606)
        optional = {"NewRemoteHost", "NewEnabled", "NewPortMappingDescription", "NewLeaseDuration"}
        if any(name not in arguments for name in signature[0] if name not in optional):
            raise ActionError(402)
        state.expire(self._clock())
        match action:
            case "AddPortMapping":
                self._add(arguments, state)
                return {}
            case "DeletePortMapping":
                key = _mapping_key(arguments)
                if key not in state.mappings:
                    raise ActionError(714)
                state.remove(key)
                return {}
            case "GetGenericPortMappingEntry":
                index = _number(arguments["NewPortMappingIndex"], 0, 65_535)
                if index >= len(state.mappings):
                    raise ActionError(713)
                mapping = list(state.mappings.values())[index]
                return {
                    "NewRemoteHost": mapping.remote_host,
                    "NewExternalPort": str(mapping.external_port),
                    "NewProtocol": mapping.protocol,
                    **self._target(mapping),
                }
            case "GetSpecificPortMappingEntry":
                found = state.mappings.get(_mapping_key(arguments))
                if found is None:
                    raise ActionError(714)
                return self._target(found)
        values = self._values()
        return {name: values[name] for name in signature[1]}

    def _values(self) -> dict[str, str]:
        uptime = UPTIME_AT_START + int(self._clock() - self._start_time)
        return {
            "NewDefaultConnectionService": (
                f"{self.names[2]}:WANConnectionDevice:1,urn:upnp-org:serviceId:WANIPConn1"
            ),
            "NewWANAccessType": "Cable",
            "NewLayer1UpstreamMaxBitRate": "20000000",
            "NewLayer1DownstreamMaxBitRate": "200000000",
            "NewPhysicalLinkStatus": "Up",
            # The counters are 32 bits wide and wrap around, as real ones do.
            "NewTotalBytesSent": str(uptime * 9_137 % 2**32),
            "NewTotalBytesReceived": str(uptime * 71_993 % 2**32),
            "NewTotalPacketsSent": str(uptime * 31 % 2**32),
            "NewTotalPacketsReceived": str(uptime * 67 % 2**32),
            "NewConnectionType": "IP_Routed",
            "NewPossibleConnectionTypes": "IP_Routed",
            "NewConnectionStatus": "Connected",
            "NewLastConnectionError": "ERROR_NONE",
            "NewUptime": str(uptime),
            "NewRSIPAvailable": "0",
            "NewNATEnabled": "1",
            "NewExternalIPAddress": str(self.settings.external_address),
        }

    def _target(self, mapping: Mapping) -> dict[str, str]:
        left = 0 if mapping.expires is None else max(1, int(mapping.expires - self._clock()))
        return {
            "NewInternalPort": str(mapping.internal_port),
            "NewInternalClient": mapping.internal_client,
            "NewEnabled": str(int(mapping.enabled)),
            "NewPortMappingDescription": mapping.description,
            "NewLeaseDuration": str(left),
        }

    def _add(self, arguments: dict[str, str], state: SourceState) -> None:
        key = _mapping_key(arguments)
        internal_port = _number(arguments["NewInternalPort"], 1, 65_535)
        try:
            client = str(IPv4Address(arguments["NewInternalClient"]))
        except ValueError:
            # A name would have to be resolved, which the honeypot never does.
            raise ActionError(402) from None
        remote_host = arguments.get("NewRemoteHost", "")
        if len(remote_host) > MAX_TEXT:
            raise ActionError(402)
        lease = _number(arguments.get("NewLeaseDuration") or "0", 0, 2**32 - 1)
        if key[0] == 0:
            raise ActionError(716)
        existing = state.mappings.get(key)
        if existing is not None and existing.internal_client != client:
            raise ActionError(718)
        if existing is None and len(state.added) >= self.settings.max_port_mappings:
            raise ActionError(728)
        state.mappings[key] = Mapping(
            remote_host,
            *key,
            internal_port,
            client,
            arguments.get("NewEnabled", "1").lower() not in ("0", "false", "no"),
            arguments.get("NewPortMappingDescription", "")[:MAX_TEXT],
            self._clock() + min(lease, MAX_LEASE) if lease else None,
        )
        if existing is None:
            state.added.add(key)


def _device(
    kind: str,
    friendly_name: str,
    details: str,
    name: str,
    service: Service,
    embedded: str = "",
    extra: str = "",
) -> str:
    children = f"<deviceList>{embedded}</deviceList>" if embedded else ""
    return (
        f"<device><deviceType>{kind}</deviceType><friendlyName>{friendly_name}</friendlyName>"
        f"{details}<UDN>{name}</UDN><serviceList><service>"
        f"<serviceType>{service.type}</serviceType><serviceId>{service.id}</serviceId>"
        f"<SCPDURL>{service.description_path}</SCPDURL>"
        f"<controlURL>{service.control_path}</controlURL>"
        f"<eventSubURL>{service.event_path}</eventSubURL>"
        f"</service></serviceList>{children}{extra}</device>"
    )


def _service_description(service: Service) -> bytes:
    actions = []
    variables: dict[str, None] = {}
    for action, (inputs, outputs) in service.actions.items():
        arguments = []
        for direction, names in (("in", inputs), ("out", outputs)):
            for name in names:
                variable = _VARIABLES.get(name, name.removeprefix("New"))
                variables[variable] = None
                arguments.append(
                    f"<argument><name>{name}</name><direction>{direction}</direction>"
                    f"<relatedStateVariable>{variable}</relatedStateVariable></argument>"
                )
        listed = f"<argumentList>{''.join(arguments)}</argumentList>" if arguments else ""
        actions.append(f"<action><name>{action}</name>{listed}</action>")
    table = "".join(
        f'<stateVariable sendEvents="no"><name>{name}</name>'
        f"<dataType>{_TYPES.get(name, 'string')}</dataType></stateVariable>"
        for name in variables
    )
    return (
        '<?xml version="1.0"?>\r\n<scpd xmlns="urn:schemas-upnp-org:service-1-0">'
        "<specVersion><major>1</major><minor>0</minor></specVersion>"
        f"<actionList>{''.join(actions)}</actionList>"
        f"<serviceStateTable>{table}</serviceStateTable></scpd>\r\n"
    ).encode()
