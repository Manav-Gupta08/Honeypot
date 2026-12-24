"""The device web interface honeypot plugin: a router, an IP camera or a NAS.

Attackers log in with a default password or use a known flaw of such devices, then
change settings or run commands. Commands run in the simulated shell on a private
copy of the simulated filesystem, and no request makes the honeypot contact another
host. Each source address sees only its own changes.
"""

import asyncio
import hashlib
import secrets
import time
from collections import OrderedDict
from uuid import UUID

from honeypot.common.errors import PluginError
from honeypot.common.text import decode_bytes
from honeypot.deception.auth import WILDCARD, is_allowed, record_login
from honeypot.deception.database.common import SourceStates
from honeypot.deception.iot.common import EVIDENCE_LIMIT, Finding
from honeypot.deception.iot.web import pages, rules
from honeypot.deception.iot.web.devices import (
    BACKUP_PATH,
    DEVICES,
    LOGIN_PATH,
    LOGOUT_PATH,
    Action,
    Form,
    Page,
)
from honeypot.deception.iot.web.exploits import (
    MAX_COMMAND_CHARACTERS,
    SHELL_SYNTAX,
    Attempt,
    Parameters,
    Reply,
    bypasses_login,
    find_exploit,
)
from honeypot.deception.iot.web.picture import corridor
from honeypot.deception.iot.web.settings import DeviceKind, DeviceWebSettings
from honeypot.deception.remote.common import open_shell
from honeypot.deception.system import FilesystemError, SystemProfile, VirtualFilesystem
from honeypot.deception.web.forms import parse_urlencoded
from honeypot.deception.web.http.profiles import Response
from honeypot.deception.web.http.server import (
    HTTPRequest,
    HTTPServer,
    SubmittedForm,
    normalize_path,
    parse_basic_credentials,
    parse_form,
)
from honeypot.network.tcp import TCPConnection
from honeypot.plugins.base import (
    InteractionLevel,
    PluginCategory,
    PluginContext,
    PluginMetadata,
    ProtocolSpec,
)
from honeypot.plugins.network import NetworkHoneypot
from honeypot.sessions.manager import Session
from honeypot.telemetry.events import Event, EventType, Transport

HTTP_PORT = 8088
SESSION_COOKIE = "SESSIONID"
WEB_ROOT = "/www"
MAX_LOGIN_TOKENS = 8
"""Logins remembered for one source address."""
MAX_ACCOUNTS = 8
"""Users one source address may add or change."""
MAX_VALUE_CHARACTERS = 256
_HTML = "text/html; charset=utf-8"
_TEXT = "text/plain"
_XML = "application/xml"
_REASONS = {
    400: "Bad Request",
    401: "Unauthorized",
    404: "Not Found",
    405: "Method Not Allowed",
    413: "Content Too Large",
}


class SourceState:
    """What one source address did to the device."""

    def __init__(self) -> None:
        self.tokens: OrderedDict[str, float] = OrderedDict()
        """Session cookies and when they were last used."""
        self.basic: tuple[UUID, str, str] | None = None
        """The last accepted HTTP Basic login and the session it was recorded in."""
        self.accounts: dict[str, str] = {}
        """Users added and passwords changed, which replace the configured logins."""
        self.values: pages.Values = {}
        self.filesystem: VirtualFilesystem | None = None

    def set_account(self, username: str, password: str) -> bool:
        """Set the password of a user. Returns whether there is room for the user."""
        if username not in self.accounts and len(self.accounts) >= MAX_ACCOUNTS:
            return False
        self.accounts[username] = password
        self.basic = None
        return True

    def restart(self) -> None:
        """Log everyone out and forget the files, which a real device keeps in memory."""
        self.tokens.clear()
        self.basic = None
        self.filesystem = None


class DeviceServer(HTTPServer):
    """Serves the pages of one device."""

    def __init__(self, settings: DeviceWebSettings, profile: SystemProfile) -> None:
        super().__init__(settings)
        self.settings = settings
        self.profile = profile
        self.device = DEVICES[settings.device]
        self.name = settings.product_name or self.device.product_name
        self._server = settings.server or self.device.server
        self._states = SourceStates(SourceState, settings.max_tracked_sources)
        self._picture = corridor() if self.device.pictures else b""

    # Responses

    def response_headers(self, response: Response, *, keep_alive: bool) -> list[tuple[str, str]]:
        return [
            ("Server", self._server),
            *super().response_headers(response, keep_alive=keep_alive),
        ]

    def error(self, status: int) -> Response:
        reason = _REASONS.get(status, "Error")
        body = (
            f"<html><head><title>{status} {reason}</title></head>"
            f"<body><h1>{status} {reason}</h1></body></html>\n"
        )
        return Response(status, "text/html", (), body.encode())

    @staticmethod
    def _redirect(location: str, *headers: tuple[str, str]) -> Response:
        return Response(302, "text/html", (("Location", location), *headers), b"")

    def _page(
        self, page: Page, state: SourceState, *, message: str = "", output: str | None = None
    ) -> Response:
        body = pages.render_page(
            self.device,
            self.name,
            page,
            self._facts(),
            state.values,
            users=tuple(user for user in state.accounts if user != "admin"),
            message=message,
            output=output,
        )
        return Response(200, _HTML, (), body)

    def _facts(self) -> pages.Facts:
        definition = self.profile.definition
        minutes = int(time.time() - self.profile.boot_time) // 60
        return {
            "hostname": definition.hostname,
            "kernel": f"{definition.kernel.name} {definition.kernel.release}",
            "processor": definition.cpu.model_name,
            "memory": f"{definition.memory_kb // 1024} MB",
            "uptime": f"{minutes // 1440} days, {minutes // 60 % 24} hours, {minutes % 60} minutes",
            "address": definition.network.address,
            "gateway": definition.network.gateway,
            "mac": definition.network.mac.upper(),
            "external_address": str(self.settings.external_address),
        }

    # Requests

    async def handle(self, request: HTTPRequest, session: Session) -> Response:
        form = parse_form(request)
        received = self.record_request(
            request, session, form_fields=form.fields if form.parts else ()
        )
        parameters: Parameters = dict(parse_urlencoded(request.query.encode()))
        parameters.update(form.fields)
        state = self._states.get(session.source.ip)

        attempt = find_exploit(request, parameters)
        if attempt is not None:
            self._record(session, rules.exploit_finding(attempt), received)
            if self.settings.vulnerable and self.device.kind in attempt.exploit.devices:
                return self._exploited(attempt, session, state)
        else:
            self.record_uploads(request, form, session, received)
        dns = rules.dns_finding(parameters, self._dns_servers(state))
        if dns is not None:
            self._record(session, dns, received)
        bypassed = bypasses_login(parameters)
        if bypassed:
            self._record(session, rules.bypass_finding(parameters["auth"]), received)
            bypassed = self.settings.vulnerable and self.device.kind is DeviceKind.CAMERA

        path = normalize_path(request.path)
        if path is None or request.method == "CONNECT" or request.target == "*":
            return self.error(400)
        if request.method not in ("GET", "HEAD", "POST"):
            return self.error(405)
        planted = self._planted_file(path, state)
        if planted is not None:
            return planted
        denied = await self._authenticate(request, parameters, path, session, state)
        if denied is not None and not bypassed:
            return denied
        return self._serve(request, form, parameters, path, session, state, received)

    @staticmethod
    def _record(session: Session, finding: Finding, received: Event) -> None:
        session.emit(
            EventType.EXPLOIT_ATTEMPT,
            {
                "category": finding.category,
                "rule_id": finding.rule_id,
                "description": finding.description,
                "confidence": finding.confidence,
                "location": "request",
                "evidence": finding.evidence[:EVIDENCE_LIMIT],
                "related_event_id": str(received.event_id),
            },
        )

    def _dns_servers(self, state: SourceState) -> frozenset[str]:
        """The DNS servers the device uses now."""
        facts = self._facts()
        return frozenset(
            pages.current(form, field, facts, state.values)
            for page in self.device.pages
            for form in page.forms
            for field in form.fields
            if "dns" in field.name
        )

    # Logins

    async def _authenticate(
        self,
        request: HTTPRequest,
        parameters: Parameters,
        path: str,
        session: Session,
        state: SourceState,
    ) -> Response | None:
        """Check the login. Returns the response to a request that is not logged in."""
        credentials = parse_basic_credentials(request)
        if self.device.basic_realm is None:
            if credentials is not None:
                # The device has a login page and ignores this header.
                self._login(*credentials, "http-basic", path, session, state, accepted=False)
            if path == LOGIN_PATH and {"username", "password"} & parameters.keys():
                return await self._submit_login(parameters, path, session, state)
            if self._has_session(request, state):
                return None
            if path in ("/", "/index.html", "/login.html", LOGIN_PATH):
                return Response(200, _HTML, (), pages.render_login(self.device, self.name))
            if path == BACKUP_PATH or self.device.page(path) or self.device.form(path):
                return self._redirect("/login.html")
            return self.error(404)
        if credentials is not None:
            known = (session.session_id, *credentials)
            if state.basic == known:
                return None
            if self._login(*credentials, "http-basic", path, session, state):
                state.basic = known
                return None
            await asyncio.sleep(self.settings.failure_delay_seconds)
        challenge = ("WWW-Authenticate", f'Basic realm="{self.device.basic_realm}"')
        refused = self.error(401)
        return Response(401, refused.content_type, (challenge,), refused.body)

    def _login(
        self,
        username: str,
        password: str,
        method: str,
        path: str,
        session: Session,
        state: SourceState,
        *,
        accepted: bool = True,
    ) -> bool:
        if username in state.accounts:
            allowed = secrets.compare_digest(
                state.accounts[username].encode(errors="replace"),
                password[:MAX_VALUE_CHARACTERS].encode(errors="replace"),
            )
        else:
            allowed = is_allowed(self.settings.credentials, username, password)
        allowed = allowed and accepted
        record_login(
            session,
            method=method,
            username=username,
            password=password,
            target=path,
            allowed=allowed,
        )
        return allowed

    async def _submit_login(
        self, parameters: Parameters, path: str, session: Session, state: SourceState
    ) -> Response:
        username = parameters.get("username", "")
        password = parameters.get("password", "")
        if not self._login(username, password, "form", path, session, state):
            await asyncio.sleep(self.settings.failure_delay_seconds)
            body = pages.render_login(self.device, self.name, "Wrong user name or password.")
            return Response(200, _HTML, (), body)
        token = secrets.token_hex(16)
        state.tokens[token] = time.monotonic()
        while len(state.tokens) > MAX_LOGIN_TOKENS:
            state.tokens.popitem(last=False)
        cookie = ("Set-Cookie", f"{SESSION_COOKIE}={token}; path=/; HttpOnly")
        return self._redirect(self.device.home.path, cookie)

    @staticmethod
    def _token(request: HTTPRequest) -> str:
        for part in (request.header("cookie") or "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == SESSION_COOKIE:
                return value
        return ""

    def _has_session(self, request: HTTPRequest, state: SourceState) -> bool:
        token = self._token(request)
        used = state.tokens.get(token)
        if used is None:
            return False
        now = time.monotonic()
        if now - used > self.settings.session_timeout_seconds:
            del state.tokens[token]
            return False
        state.tokens[token] = now
        return True

    # Pages

    def _serve(
        self,
        request: HTTPRequest,
        form: SubmittedForm,
        parameters: Parameters,
        path: str,
        session: Session,
        state: SourceState,
        received: Event,
    ) -> Response:
        """Answer a request that is logged in."""
        found = self.device.form(path)
        if found is not None:
            page, submitted = found
            if request.method != "POST" and not parameters:
                return self._redirect(page.path)
            return self._submit(
                request, form, page, submitted, parameters, session, state, received
            )
        if request.body_truncated:
            return self.error(413)
        opened = self.device.page(path)
        if opened is not None:
            return self._page(opened, state)
        if path == LOGOUT_PATH:
            state.tokens.pop(self._token(request), None)
            return self._redirect("/login.html")
        if path in ("/", "/index.html", "/login.html", LOGIN_PATH):
            return self._redirect(self.device.home.path)
        if path in self.device.pictures:
            return Response(200, "image/jpeg", (), self._picture)
        if path == BACKUP_PATH:
            return self._backup(path, session, state, received)
        if self.device.kind is DeviceKind.CAMERA:
            if path == "/Security/users":
                return self._user_list(session, received)
            if path == "/System/configurationFile":
                return self._backup(path, session, state, received)
        return self.error(404)

    def _submit(
        self,
        request: HTTPRequest,
        upload: SubmittedForm,
        page: Page,
        form: Form,
        parameters: Parameters,
        session: Session,
        state: SourceState,
        received: Event,
    ) -> Response:
        facts = self._facts()
        changes = {
            field.name: parameters[field.name][:MAX_VALUE_CHARACTERS]
            for field in form.fields
            if field.name in parameters
            and parameters[field.name] != pages.current(form, field, facts, state.values)
        }
        filename = next((part.filename for part in upload.parts if part.filename), "unnamed file")
        finding = rules.form_finding(form, parameters, changes, filename)
        if finding is not None:
            self._record(session, finding, received)
        user = parameters.get("username", "")[:MAX_VALUE_CHARACTERS]
        match form.action:
            case Action.SAVE:
                state.values.update({(form.path, name): value for name, value in changes.items()})
                return self._page(page, state, message="Settings saved.")
            case Action.PING:
                return self._ping(page, form, parameters, session, state)
            case Action.PASSWORD:
                message = self._change_password(user or "admin", parameters, state)
                return self._page(page, state, message=message)
            case Action.ADD_USER:
                password = parameters.get("password", "")[:MAX_VALUE_CHARACTERS]
                added = bool(user and password) and state.set_account(user, password)
                message = "User added." if added else "The user could not be added."
                return self._page(page, state, message=message)
            case Action.FIRMWARE | Action.RESTORE:
                if request.body and not upload.parts and not upload.fields:
                    self._record_raw_upload(request, session)
                return self._page(page, state, message="The file is damaged or not supported.")
            case Action.REBOOT:
                state.restart()
                return self._page(page, state, message="The device is restarting. Please wait.")

    def _change_password(self, user: str, parameters: Parameters, state: SourceState) -> str:
        old = parameters.get("old_password", "")
        new = parameters.get("new_password", "")[:MAX_VALUE_CHARACTERS]
        if user in state.accounts:
            correct = state.accounts[user] == old
        else:
            correct = is_allowed(self.settings.credentials, user, old)
        if not correct:
            return "The current password is wrong."
        if not new or parameters.get("confirm_password", new)[:MAX_VALUE_CHARACTERS] != new:
            return "The new passwords do not match."
        if not state.set_account(user, new):
            return "The password could not be changed."
        return "Password changed."

    @staticmethod
    def _record_raw_upload(request: HTTPRequest, session: Session) -> None:
        """A file sent as the whole body instead of in a form."""
        session.emit(
            EventType.FILE_UPLOADED,
            {
                "filename": None,
                "size": len(request.body),
                "sha256": hashlib.sha256(request.body).hexdigest(),
                "content_type": request.header("content-type"),
                "truncated": request.body_truncated,
            },
            content=request.body,
        )

    def _ping(
        self,
        page: Page,
        form: Form,
        parameters: Parameters,
        session: Session,
        state: SourceState,
    ) -> Response:
        host = parameters.get(form.target, "")[:MAX_COMMAND_CHARACTERS]
        if not host.strip():
            return self._page(page, state, message="Enter an address.")
        if not self.settings.vulnerable and (SHELL_SYNTAX.search(host) or not host.isprintable()):
            return self._page(page, state, message="The address is not valid.")
        output = self._run(f"ping -c 4 {host}", session, state)
        return self._page(page, state, output=decode_bytes(output))

    def _user_list(self, session: Session, received: Event) -> Response:
        """The user list of Hikvision cameras, which exploits of the bypass read."""
        self._record_disclosure(
            session,
            "device-user-list",
            "Listed the users of the device",
            "/Security/users",
            received,
        )
        body = (
            '<?xml version="1.0" encoding="UTF-8"?>\n<UserList version="1.0">\n<User>\n'
            "<id>1</id>\n<userName>admin</userName>\n<userLevel>Administrator</userLevel>\n"
            "</User>\n</UserList>\n"
        )
        return Response(200, _XML, (), body.encode())

    def _backup(self, path: str, session: Session, state: SourceState, received: Event) -> Response:
        """The configuration as a file, with every change the source made."""
        accounts = {
            rule.username: rule.password
            for rule in reversed(self.settings.credentials)
            if rule.allow and WILDCARD not in (rule.username, rule.password)
        }
        accounts.update(state.accounts)
        body = pages.render_backup(self.device, self._facts(), state.values, accounts)
        self._record_disclosure(
            session,
            "device-config-download",
            "Downloaded the configuration of the device, which holds its passwords",
            path,
            received,
        )
        session.emit(
            EventType.FILE_DOWNLOADED,
            {
                "filename": path.rsplit("/", 1)[-1],
                "size": len(body),
                "sha256": hashlib.sha256(body).hexdigest(),
            },
        )
        disposition = ("Content-Disposition", 'attachment; filename="config.bin"')
        return Response(200, "application/octet-stream", (disposition,), body)

    @staticmethod
    def _record_disclosure(
        session: Session, rule_id: str, description: str, resource: str, received: Event
    ) -> None:
        session.emit(
            EventType.SERVICE_ENUMERATED,
            {
                "category": "device_information",
                "rule_id": rule_id,
                "description": description,
                "resource": resource,
                "related_event_id": str(received.event_id),
            },
        )

    # Commands

    def _run(self, command: str, session: Session, state: SourceState) -> bytes:
        """Run a command line in the simulated shell, on the files of this source."""
        shell = open_shell(
            self.profile,
            self.settings,
            session,
            "root",
            interactive=False,
            filesystem=state.filesystem,
        )
        if state.filesystem is None:
            state.filesystem = shell.fs
            if self.device.kind is DeviceKind.CAMERA and shell.fs.is_dir(WEB_ROOT):
                # Exploits of Hikvision cameras write to this name of the web root.
                shell.fs.symlink(WEB_ROOT, "/webLib")
        shell.cwd = "/"
        output, _ = shell.execute(command)
        return output

    def _exploited(self, attempt: Attempt, session: Session, state: SourceState) -> Response:
        output = self._run(attempt.command, session, state)
        if attempt.exploit.reply is Reply.BLIND:
            return Response(200, "text/html", (), b"OK\n")
        return Response(200, _TEXT, (), output)

    def _planted_file(self, path: str, state: SourceState) -> Response | None:
        """A file that injected commands left in the web root, which is how they are checked."""
        if state.filesystem is None:
            return None
        try:
            if not state.filesystem.lookup(WEB_ROOT + path).is_file:
                return None
            return Response(200, _TEXT, (), state.filesystem.read(WEB_ROOT + path))
        except FilesystemError:
            return None


class DeviceWebHoneypot(NetworkHoneypot):
    """Web interface of an embedded device with default passwords and known flaws."""

    metadata = PluginMetadata(
        id="device-web",
        name="Device web interface honeypot",
        version="0.1.0",
        description=(
            "Web interface of a router, an IP camera or a NAS. It accepts default passwords, "
            "lets each source change its own settings, recognises known device exploits and "
            "runs injected commands in a simulated shell."
        ),
        category=PluginCategory.IOT,
        protocols=(ProtocolSpec(name="http", transport=Transport.TCP, default_port=HTTP_PORT),),
        interaction_levels=frozenset({InteractionLevel.APPLICATION, InteractionLevel.SYSTEM}),
        settings_model=DeviceWebSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, DeviceWebSettings):
            raise PluginError("device web interface honeypot received settings of the wrong type")
        self._settings = context.settings
        self._server: DeviceServer | None = None

    @property
    def interaction_level(self) -> InteractionLevel:
        return self._settings.interaction_level

    async def prepare(self) -> None:
        self._server = DeviceServer(self._settings, self._settings.load_system_profile())

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        if self._server is None:
            raise PluginError("device web interface honeypot is not prepared")
        await self._server(connection, session)
