"""Application profiles: data-driven descriptions of the site an HTTP honeypot imitates.

A profile is a directory containing ``profile.yaml`` and the response bodies it
references. Bodies may use ``{{ name }}`` placeholders, filled from the profile's
``variables`` (which settings can override) when the profile is loaded. The
placeholder ``{{ server }}`` always holds the profile's Server header, and the error
page may also use ``{{ status }}`` and ``{{ reason }}``, filled per response.
"""

import html
import http
import json
import re
from dataclasses import dataclass
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Literal, Self

import yaml
from pydantic import Field, ValidationError, field_validator, model_validator

from honeypot.common.errors import ConfigurationError
from honeypot.config.loader import format_validation_error
from honeypot.config.models import StrictModel

MAX_PROFILE_FILE_BYTES = 1024 * 1024
_PACKAGE = "honeypot.deception.web.http"
RUNTIME_VARIABLES = frozenset({"status", "reason"})

_FILENAME = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"
_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$")
_METHOD = r"^[A-Z][A-Z-]{0,19}$"
_PLACEHOLDER = re.compile(r"\{\{\s*([a-z_][a-z0-9_]{0,63})\s*\}\}")
_RESERVED_HEADERS = frozenset(
    {"content-length", "content-type", "date", "server", "connection", "transfer-encoding"}
)


class ProfileError(ConfigurationError):
    """A profile is missing, malformed or references files that do not exist."""


def _check_headers(headers: dict[str, str]) -> dict[str, str]:
    for name, value in headers.items():
        if not _HEADER_NAME.match(name):
            raise ValueError(f"invalid header name {name!r}")
        if name.lower() in _RESERVED_HEADERS:
            raise ValueError(f"header {name!r} is set automatically and cannot be configured")
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
            raise ValueError(f"header {name!r} contains control characters")
    return headers


class LoginCapture(StrictModel):
    kind: Literal["form", "json", "xmlrpc"] = "form"
    username_field: str = Field(default="username", min_length=1, max_length=128)
    password_field: str = Field(default="password", min_length=1, max_length=128)


class ResponseDefinition(StrictModel):
    status: int = Field(default=200, ge=200, le=599)
    content_type: str = Field(default="text/html; charset=UTF-8", min_length=1, max_length=200)
    headers: dict[str, str] = Field(default_factory=dict)
    body_file: str | None = Field(default=None, pattern=_FILENAME)
    body: str | None = None

    @field_validator("headers")
    @classmethod
    def _validate_headers(cls, value: dict[str, str]) -> dict[str, str]:
        return _check_headers(value)

    @field_validator("status")
    @classmethod
    def _validate_status(cls, value: int) -> int:
        if value in (204, 304):
            raise ValueError("statuses without a body (204, 304) are not supported")
        return value

    @model_validator(mode="after")
    def _single_body_source(self) -> Self:
        if self.body_file is not None and self.body is not None:
            raise ValueError("set either body or body_file, not both")
        return self


class RouteDefinition(ResponseDefinition):
    path: str = Field(pattern=r"^/[^\s?#]{0,1023}$")
    match: Literal["exact", "prefix"] = "exact"
    methods: tuple[str, ...] = Field(default=("GET",), min_length=1)
    login: LoginCapture | None = None

    @field_validator("methods")
    @classmethod
    def _validate_methods(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for method in value:
            if not re.match(_METHOD, method):
                raise ValueError(f"invalid method {method!r}")
        return value


class ProfileDefinition(StrictModel):
    name: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    description: str = ""
    interaction_level: Literal[1, 2]
    server: str = Field(default="", max_length=200)
    headers: dict[str, str] = Field(default_factory=dict)
    variables: dict[str, str] = Field(default_factory=dict)
    error_page: str | None = Field(default=None, pattern=_FILENAME)
    not_found: ResponseDefinition | None = None
    routes: tuple[RouteDefinition, ...] = ()

    @field_validator("headers")
    @classmethod
    def _validate_headers(cls, value: dict[str, str]) -> dict[str, str]:
        return _check_headers(value)

    @model_validator(mode="after")
    def _check_route_conflicts(self) -> Self:
        claimed: set[tuple[str, str, str]] = set()
        for route in self.routes:
            methods = set(route.methods)
            if "GET" in methods:
                methods.add("HEAD")
            for method in methods:
                key = (route.match, route.path, method)
                if key in claimed:
                    raise ValueError(
                        f"more than one {route.match} route handles {method} {route.path}"
                    )
                claimed.add(key)
        return self

    @field_validator("variables")
    @classmethod
    def _validate_variables(cls, value: dict[str, str]) -> dict[str, str]:
        for name in value:
            if not re.match(r"^[a-z_][a-z0-9_]{0,63}$", name):
                raise ValueError(f"invalid variable name {name!r}")
            if name == "server" or name in RUNTIME_VARIABLES:
                raise ValueError(f"variable name {name!r} is reserved")
        return value


@dataclass(frozen=True)
class Response:
    status: int
    content_type: str
    headers: tuple[tuple[str, str], ...]
    body: bytes


@dataclass(frozen=True)
class Route:
    path: str
    prefix: bool
    methods: frozenset[str]
    response: Response
    login: LoginCapture | None


@dataclass(frozen=True)
class RouteMatch:
    route: Route | None
    method_allowed: bool


class Profile:
    """A loaded profile with every response body rendered and ready to serve."""

    def __init__(
        self,
        definition: ProfileDefinition,
        routes: tuple[Route, ...],
        not_found: Response | None,
        error_template: str,
    ) -> None:
        self.name = definition.name
        self.description = definition.description
        self.interaction_level = definition.interaction_level
        self.server = definition.server
        self.headers = tuple(definition.headers.items())
        self._exact: dict[str, list[Route]] = {}
        prefixes: dict[str, list[Route]] = {}
        for route in routes:
            (prefixes if route.prefix else self._exact).setdefault(route.path, []).append(route)
        self._prefixes = sorted(prefixes.items(), key=lambda item: len(item[0]), reverse=True)
        self._not_found = not_found
        self._error_template = error_template
        self._errors: dict[int, Response] = {}

    def match(self, method: str, path: str) -> RouteMatch:
        candidates = self._exact.get(path)
        if candidates is None:
            candidates = next(
                (group for prefix, group in self._prefixes if path.startswith(prefix)), None
            )
        if not candidates:
            return RouteMatch(None, method_allowed=False)
        for route in candidates:
            if method in route.methods or (method == "HEAD" and "GET" in route.methods):
                return RouteMatch(route, method_allowed=True)
        return RouteMatch(candidates[0], method_allowed=False)

    def not_found(self) -> Response:
        return self._not_found or self.error(404)

    def error(self, status: int) -> Response:
        cached = self._errors.get(status)
        if cached is not None:
            return cached
        try:
            reason = http.HTTPStatus(status).phrase
        except ValueError:
            reason = ""
        body = (
            self._error_template.replace("{{ status }}", str(status))
            .replace("{{ reason }}", reason)
            .encode("utf-8")
        )
        response = Response(status, "text/html", (), body)
        self._errors[status] = response
        return response


_DEFAULT_ERROR_TEMPLATE = (
    "<html>\r\n<head><title>{{ status }} {{ reason }}</title></head>\r\n<body>\r\n"
    "<center><h1>{{ status }} {{ reason }}</h1></center>\r\n</body>\r\n</html>\r\n"
)


def builtin_profiles() -> list[str]:
    root = resources.files(_PACKAGE).joinpath("profiles")
    return sorted(
        entry.name
        for entry in root.iterdir()
        if entry.is_dir() and entry.joinpath("profile.yaml").is_file()
    )


def load_builtin_profile(name: str, overrides: dict[str, str] | None = None) -> Profile:
    if not re.match(r"^[a-z0-9][a-z0-9-]{0,63}$", name) or name not in builtin_profiles():
        available = ", ".join(builtin_profiles())
        raise ProfileError(f"unknown profile {name!r} (built-in profiles: {available})")
    root = resources.files(_PACKAGE).joinpath("profiles", name)
    return _load(root, overrides or {}, label=f"built-in profile {name!r}")


def load_profile_directory(path: Path, overrides: dict[str, str] | None = None) -> Profile:
    if not path.is_dir():
        raise ProfileError(f"profile directory not found: {path}")
    return _load(path, overrides or {}, label=f"profile {path}")


def _load(root: Traversable, overrides: dict[str, str], *, label: str) -> Profile:
    raw = _read_file(root, "profile.yaml", label)
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise ProfileError(f"{label}: invalid YAML: {exc}") from exc
    try:
        definition = ProfileDefinition.model_validate(data)
    except ValidationError as exc:
        raise ProfileError(format_validation_error(exc, f"{label} is invalid")) from exc
    unknown = sorted(set(overrides) - set(definition.variables))
    if unknown:
        raise ProfileError(f"{label}: unknown variables in settings: {', '.join(unknown)}")
    variables = {**definition.variables, **overrides, "server": definition.server}

    def render(response: ResponseDefinition, *, runtime: bool = False) -> Response:
        if response.body_file is not None:
            template = _read_file(root, response.body_file, label).decode("utf-8")
        else:
            template = response.body or ""
        body = _substitute(template, variables, response.content_type, label, runtime=runtime)
        return Response(
            response.status,
            response.content_type,
            tuple(response.headers.items()),
            body.encode("utf-8"),
        )

    routes = tuple(
        Route(
            path=route.path,
            prefix=route.match == "prefix",
            methods=frozenset(route.methods),
            response=render(route),
            login=route.login,
        )
        for route in definition.routes
    )
    not_found = render(definition.not_found) if definition.not_found is not None else None
    if definition.error_page is not None:
        raw_error = _read_file(root, definition.error_page, label).decode("utf-8")
        error_template = _substitute(raw_error, variables, "text/html", label, runtime=True)
    else:
        error_template = _DEFAULT_ERROR_TEMPLATE
    return Profile(definition, routes, not_found, error_template)


def _read_file(root: Traversable, name: str, label: str) -> bytes:
    if not re.match(_FILENAME, name):
        raise ProfileError(f"{label}: invalid file name {name!r}")
    entry = root.joinpath(name)
    if isinstance(root, Path) and isinstance(entry, Path):
        resolved_root = root.resolve()
        resolved = entry.resolve()
        if not resolved.is_relative_to(resolved_root):
            raise ProfileError(f"{label}: {name!r} resolves outside the profile directory")
    if not entry.is_file():
        raise ProfileError(f"{label}: file not found: {name}")
    with entry.open("rb") as handle:
        data = handle.read(MAX_PROFILE_FILE_BYTES + 1)
    if len(data) > MAX_PROFILE_FILE_BYTES:
        raise ProfileError(f"{label}: {name} is larger than {MAX_PROFILE_FILE_BYTES} bytes")
    return data


def _substitute(
    template: str,
    variables: dict[str, str],
    content_type: str,
    label: str,
    *,
    runtime: bool,
) -> str:
    media_type = content_type.split(";", 1)[0].strip().lower()

    def escape(value: str) -> str:
        if media_type in ("text/html", "application/xhtml+xml") or media_type.endswith("xml"):
            return html.escape(value, quote=True)
        if media_type == "application/json" or media_type.endswith("+json"):
            return json.dumps(value)[1:-1]
        return value

    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if runtime and name in RUNTIME_VARIABLES:
            return "{{ " + name + " }}"
        if name not in variables:
            raise ProfileError(f"{label}: unknown placeholder {{{{ {name} }}}}")
        return escape(variables[name])

    return _PLACEHOLDER.sub(replace, template)
