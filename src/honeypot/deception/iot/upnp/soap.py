"""SOAP calls and answers as UPnP control uses them."""

from dataclasses import dataclass
from xml.etree import ElementTree
from xml.sax.saxutils import escape

MAX_ARGUMENTS = 32
_ENVELOPE = "{http://schemas.xmlsoap.org/soap/envelope/}"

ERRORS = {
    401: "Invalid Action",
    402: "Invalid Args",
    606: "Action not authorized",
    713: "SpecifiedArrayIndexInvalid",
    714: "NoSuchEntryInArray",
    716: "WildCardNotPermittedInExtPort",
    718: "ConflictInMappingEntry",
    728: "NoPortMapsAvailable",
}


class SOAPError(Exception):
    """A body that is not a SOAP call."""


@dataclass(frozen=True)
class Call:
    action: str
    arguments: dict[str, str]


def parse_call(body: bytes) -> Call:
    """Read the action and its arguments from a SOAP envelope.

    The decoded text is what gets parsed, so a document cannot hide a DTD behind
    another encoding. Documents with a DTD are refused, which rules out entity
    expansion.
    """
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        raise SOAPError("body is not UTF-8") from None
    lowered = text.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise SOAPError("document type declarations are not accepted")
    try:
        root = ElementTree.fromstring(text.strip())  # noqa: S314 - DTDs are rejected above
    except ElementTree.ParseError as exc:
        raise SOAPError(f"body is not XML: {exc}") from None
    content = root.find(f"{_ENVELOPE}Body")
    if root.tag != f"{_ENVELOPE}Envelope" or content is None or not len(content):
        raise SOAPError("body is not a SOAP envelope with a call")
    action = content[0]
    if len(action) > MAX_ARGUMENTS:
        raise SOAPError(f"more than {MAX_ARGUMENTS} arguments")
    arguments = {_local_name(item.tag): (item.text or "").strip() for item in action}
    return Call(_local_name(action.tag), arguments)


def _local_name(tag: str) -> str:
    return tag.rpartition("}")[2]


def header_action(value: str | None) -> tuple[str, str] | None:
    """Split a ``SOAPAction`` header into the service type and the action."""
    if value is None:
        return None
    service, separator, action = value.strip().strip('"').rpartition("#")
    return (service, action) if separator and action else None


def _envelope(content: str) -> bytes:
    return (
        '<?xml version="1.0"?>\r\n'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
        f"<s:Body>{content}</s:Body></s:Envelope>\r\n"
    ).encode()


def result(service: str, action: str, values: dict[str, str]) -> bytes:
    fields = "".join(f"<{name}>{escape(value)}</{name}>" for name, value in values.items())
    return _envelope(f'<u:{action}Response xmlns:u="{service}">{fields}</u:{action}Response>')


def fault(code: int) -> bytes:
    return _envelope(
        "<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring>"
        '<detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0">'
        f"<errorCode>{code}</errorCode><errorDescription>{ERRORS[code]}</errorDescription>"
        "</UPnPError></detail></s:Fault>"
    )
