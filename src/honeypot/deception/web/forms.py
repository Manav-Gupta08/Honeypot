"""Parsing of request bodies: URL-encoded forms, multipart uploads, JSON objects and
XML-RPC calls.

These parsers only extract data for recording. They are bounded in the number of
parts and values they return and never fail on malformed input; anything they
cannot parse is simply not extracted.
"""

import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl
from xml.etree import ElementTree

from honeypot.common.text import decode_bytes

MAX_PARTS = 100
MAX_XMLRPC_CALLS = 200
MAX_XMLRPC_DEPTH = 8

_DISPOSITION_NAME = re.compile(r'(?:^|;)\s*name\s*=\s*(?:"([^"]{0,256})"|([^;\s]{1,256}))', re.I)
_DISPOSITION_FILENAME = re.compile(
    r'(?:^|;)\s*filename\s*=\s*(?:"([^"]{0,1024})"|([^;\s]{1,1024}))', re.I
)

# Position of the username and password arguments in XML-RPC methods that authenticate.
_XMLRPC_CREDENTIAL_ARGUMENTS: dict[str, tuple[int, int]] = {
    "wp.getUsersBlogs": (0, 1),
    "blogger.getUsersBlogs": (1, 2),
    "blogger.getUserInfo": (1, 2),
    "metaWeblog.getUsersBlogs": (1, 2),
    "metaWeblog.getRecentPosts": (1, 2),
    "wp.getProfile": (1, 2),
    "wp.getPosts": (1, 2),
    "wp.getPost": (1, 2),
    "wp.getOptions": (1, 2),
    "wp.getUsers": (1, 2),
    "wp.getCategories": (1, 2),
    "wp.getComments": (1, 2),
}


@dataclass(frozen=True)
class FormPart:
    name: str | None
    filename: str | None
    content_type: str | None
    data: bytes


def media_type(content_type: str | None) -> str:
    if not content_type:
        return ""
    return content_type.split(";", 1)[0].strip().lower()


def content_type_parameter(content_type: str, name: str) -> str | None:
    pattern = re.compile(
        rf'(?:^|;)\s*{re.escape(name)}\s*=\s*(?:"([^"]{{0,256}})"|([^;\s]{{1,256}}))', re.I
    )
    match = pattern.search(content_type)
    if match is None:
        return None
    return match.group(1) if match.group(1) is not None else match.group(2)


def parse_urlencoded(body: bytes) -> list[tuple[str, str]]:
    return parse_qsl(
        decode_bytes(body), keep_blank_values=True, max_num_fields=None, errors="replace"
    )[:MAX_PARTS]


def parse_json_fields(body: bytes) -> dict[str, str]:
    """Top-level members of a JSON object body. Numbers and booleans become their JSON
    text; nested objects, arrays and nulls are skipped."""
    try:
        document = json.loads(body)
    except (ValueError, RecursionError):
        return {}
    if not isinstance(document, dict):
        return {}
    fields: dict[str, str] = {}
    for key, value in list(document.items())[:MAX_PARTS]:
        if isinstance(value, str):
            fields[key] = value
        elif isinstance(value, bool | int | float):
            fields[key] = json.dumps(value)
    return fields


def parse_multipart(body: bytes, boundary: str) -> list[FormPart]:
    if not boundary or len(boundary) > 200:
        return []
    delimiter = b"--" + boundary.encode("latin-1", errors="replace")
    parts: list[FormPart] = []
    for section in body.split(delimiter)[1 : MAX_PARTS + 1]:
        if section.startswith(b"--"):
            break
        section = section.removeprefix(b"\r\n").removeprefix(b"\n")
        header_blob, separator, data = section.partition(b"\r\n\r\n")
        if not separator:
            header_blob, separator, data = section.partition(b"\n\n")
            if not separator:
                continue
        if data.endswith(b"\r\n"):
            data = data[:-2]
        elif data.endswith(b"\n"):
            data = data[:-1]
        headers: dict[str, str] = {}
        for line in decode_bytes(header_blob).splitlines()[:20]:
            key, colon, value = line.partition(":")
            if colon:
                headers[key.strip().lower()] = value.strip()
        disposition = headers.get("content-disposition", "")
        parts.append(
            FormPart(
                name=_first_group(_DISPOSITION_NAME.search(disposition)),
                filename=_first_group(_DISPOSITION_FILENAME.search(disposition)),
                content_type=headers.get("content-type"),
                data=data,
            )
        )
    return parts


def _first_group(match: re.Match[str] | None) -> str | None:
    if match is None:
        return None
    return match.group(1) if match.group(1) is not None else match.group(2)


def extract_xmlrpc_credentials(body: bytes) -> list[tuple[str, str]]:
    """Return ``(username, password)`` pairs from XML-RPC calls, including multicalls.

    The body is decoded as UTF-8 before inspection and the decoded text is what gets
    parsed, so a document cannot hide a DTD behind another encoding. Documents with a
    DTD are not parsed at all, which rules out entity expansion attacks.
    """
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return []
    lowered = text.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        return []
    try:
        root = ElementTree.fromstring(text)  # noqa: S314 - DTDs are rejected above
    except ElementTree.ParseError:
        return []
    if root.tag != "methodCall":
        return []
    method = (root.findtext("methodName") or "").strip()
    params = [_xmlrpc_value(value, 0) for value in root.findall("./params/param/value")]
    calls: list[tuple[str, list[Any]]] = []
    if method == "system.multicall" and params and isinstance(params[0], list):
        for call in params[0][:MAX_XMLRPC_CALLS]:
            if isinstance(call, dict) and isinstance(call.get("params"), list):
                calls.append((str(call.get("methodName", "")), call["params"]))
    else:
        calls.append((method, params))
    credentials: list[tuple[str, str]] = []
    for name, arguments in calls:
        positions = _XMLRPC_CREDENTIAL_ARGUMENTS.get(name)
        if positions is None or len(arguments) <= max(positions):
            continue
        username, password = arguments[positions[0]], arguments[positions[1]]
        if isinstance(username, str) and isinstance(password, str):
            credentials.append((username, password))
    return credentials


def _xmlrpc_value(element: ElementTree.Element, depth: int) -> Any:
    if depth > MAX_XMLRPC_DEPTH:
        return None
    children = list(element)
    if not children:
        return element.text or ""
    typed = children[0]
    if typed.tag == "array":
        return [_xmlrpc_value(value, depth + 1) for value in typed.findall("./data/value")]
    if typed.tag == "struct":
        result: dict[str, Any] = {}
        for member in typed.findall("member"):
            name = member.findtext("name")
            value = member.find("value")
            if name is not None and value is not None:
                result[name] = _xmlrpc_value(value, depth + 1)
        return result
    return typed.text or ""
