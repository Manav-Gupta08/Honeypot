"""The FTP honeypot plugin."""

import asyncio
import contextlib
import hashlib
import ipaddress
import posixpath
import re
import stat
import time
from collections.abc import Awaitable, Callable

from honeypot.common.errors import PluginError
from honeypot.deception.auth import is_allowed, record_login
from honeypot.deception.remote.common import open_shell
from honeypot.deception.remote.ftp.data import DATA_READ_SIZE, DataChannel, PassiveListener
from honeypot.deception.remote.ftp.settings import FTPSettings
from honeypot.deception.system import FilesystemError, Node, SystemProfile, VirtualFilesystem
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
from honeypot.telemetry.events import EventType, Transport

MAX_COMMAND_LINE = 4096
_PORT_ARGUMENT = re.compile(r"^(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3})$")
_ANONYMOUS = frozenset({"anonymous", "ftp"})
_FEATURES = (
    "211-Features:\r\n EPRT\r\n EPSV\r\n MDTM\r\n PASV\r\n REST STREAM\r\n SIZE\r\n TVFS\r\n"
    " UTF8\r\n211 End\r\n"
)
_HELP = (
    "214-The following commands are recognized.\r\n"
    " ABOR ACCT ALLO APPE CDUP CWD  DELE EPRT EPSV FEAT HELP LIST MDTM MKD\r\n"
    " MODE NLST NOOP OPTS PASS PASV PORT PWD  QUIT REIN REST RETR RMD  RNFR\r\n"
    " RNTO SITE SIZE SMNT STAT STOR STOU STRU SYST TYPE USER XCUP XCWD XMKD\r\n"
    " XPWD XRMD\r\n214 Help OK.\r\n"
)
_NO_LOGIN = "530 Please login with USER and PASS."


class _Closed(Exception):
    """The client quit or the session must end."""


class FTPSession:
    """One control connection."""

    def __init__(
        self,
        profile: SystemProfile,
        settings: FTPSettings,
        connection: TCPConnection,
        session: Session,
    ) -> None:
        self.profile = profile
        self.settings = settings
        self.connection = connection
        self.session = session
        self.username: str | None = None
        self.pending_user: str | None = None
        self.logged_in = False
        self.fs: VirtualFilesystem | None = None
        self.root = "/"
        self.cwd = "/"
        self.binary = False
        self.rename_from: str | None = None
        self.passive: PassiveListener | None = None
        self.failures = 0
        self._buffer = bytearray()
        self._handlers: dict[str, Callable[[str], Awaitable[None]]] = {
            "USER": self._user,
            "PASS": self._pass,
            "QUIT": self._quit,
            "SYST": self._fixed("215 UNIX Type: L8"),
            "FEAT": self._feat,
            "HELP": self._help,
            "NOOP": self._fixed("200 NOOP ok."),
            "OPTS": self._opts,
            "PWD": self._pwd,
            "XPWD": self._pwd,
            "CWD": self._cwd,
            "XCWD": self._cwd,
            "CDUP": self._cdup,
            "XCUP": self._cdup,
            "TYPE": self._type,
            "MODE": self._fixed("200 Mode set to S."),
            "STRU": self._fixed("200 Structure set to F."),
            "PASV": self._pasv,
            "EPSV": self._epsv,
            "PORT": self._port,
            "EPRT": self._port,
            "LIST": self._list,
            "NLST": self._nlst,
            "RETR": self._retr,
            "STOR": self._stor,
            "APPE": self._appe,
            "STOU": self._stor,
            "SIZE": self._size,
            "MDTM": self._mdtm,
            "DELE": self._dele,
            "MKD": self._mkd,
            "XMKD": self._mkd,
            "RMD": self._rmd,
            "XRMD": self._rmd,
            "RNFR": self._rnfr,
            "RNTO": self._rnto,
            "REST": self._fixed("350 Restart position accepted (0)."),
            "ABOR": self._fixed("225 No transfer to ABOR."),
            "ALLO": self._fixed("202 ALLO command ignored."),
            "STAT": self._fixed("211 FTP server status: OK"),
            "SITE": self._site,
        }
        self._public = {"USER", "PASS", "QUIT", "SYST", "FEAT", "HELP", "NOOP", "OPTS"}

    # Control connection

    async def reply(self, text: str) -> None:
        await self.connection.write(text.encode("utf-8", "surrogateescape") + b"\r\n")

    async def run(self) -> None:
        await self.reply(f"220 {self.settings.banner}")
        try:
            while True:
                line = await self._read_line()
                if line is None:
                    return
                await self._dispatch(line)
        except _Closed:
            return
        finally:
            if self.passive is not None:
                await self.passive.close()

    async def _read_line(self) -> str | None:
        while b"\n" not in self._buffer:
            if len(self._buffer) > MAX_COMMAND_LINE:
                self.session.emit(
                    EventType.PROTOCOL_VIOLATION,
                    {"reason": "line_too_long", "raw_preview": self._text(self._buffer[:256])},
                )
                await self.reply("500 Input line too long.")
                raise _Closed
            data = await self.connection.read(4096)
            if not data:
                return None
            self._buffer += data
        line, _, rest = self._buffer.partition(b"\n")
        self._buffer = bytearray(rest)
        return self._text(bytes(line).rstrip(b"\r"))

    @staticmethod
    def _text(data: bytes | bytearray) -> str:
        return bytes(data).decode("utf-8", "surrogateescape")

    async def _dispatch(self, line: str) -> None:
        verb, _, argument = line.strip().partition(" ")
        verb = verb.upper()
        if not verb:
            return
        if verb != "PASS" and not self.session.closed:
            self.session.emit(
                EventType.COMMAND_EXECUTED,
                {"command": line[:MAX_COMMAND_LINE], "working_directory": self.cwd},
            )
        handler = self._handlers.get(verb)
        if handler is None:
            await self.reply("500 Unknown command.")
            return
        if verb not in self._public and not self.logged_in:
            await self.reply(_NO_LOGIN)
            return
        await handler(argument)

    def _fixed(self, text: str) -> Callable[[str], Awaitable[None]]:
        async def handler(argument: str) -> None:
            await self.reply(text)

        return handler

    # Login

    async def _user(self, argument: str) -> None:
        if self.logged_in:
            await self.reply("530 Can't change to another user.")
            return
        self.pending_user = argument.strip()
        await self.reply("331 Please specify the password.")

    async def _pass(self, argument: str) -> None:
        if self.logged_in:
            await self.reply("230 Already logged in.")
            return
        username = self.pending_user
        if username is None:
            await self.reply("503 Login with USER first.")
            return
        self.pending_user = None
        allowed = is_allowed(self.settings.credentials, username, argument)
        record_login(
            self.session, method="password", username=username, password=argument, allowed=allowed
        )
        if allowed:
            self._start(username)
            await self.reply("230 Login successful.")
            return
        self.failures += 1
        await asyncio.sleep(self.settings.failure_delay_seconds)
        await self.reply("530 Login incorrect.")
        if self.failures >= self.settings.max_auth_attempts:
            raise _Closed

    def _start(self, username: str) -> None:
        anonymous = username.lower() in _ANONYMOUS
        shell = open_shell(
            self.profile,
            self.settings,
            self.session,
            "root" if anonymous else username,
            interactive=False,
        )
        fs = shell.fs
        if anonymous:
            uid = fs.uid
            fs.uid = 0
            with contextlib.suppress(FilesystemError):
                fs.mkdir(self.settings.anonymous_root, parents=True)
            fs.uid = uid
            self.root = self.settings.anonymous_root
            self.cwd = "/"
        else:
            self.cwd = shell.home if fs.is_dir(shell.home) else "/"
        self.fs = fs
        self.username = username
        self.logged_in = True

    async def _quit(self, argument: str) -> None:
        await self.reply("221 Goodbye.")
        raise _Closed

    # Paths

    def _filesystem(self) -> VirtualFilesystem:
        if self.fs is None:
            raise RuntimeError("not logged in")
        return self.fs

    def _virtual(self, argument: str) -> str:
        """Return the path the client sees, normalised against the working directory."""
        return VirtualFilesystem.absolute(argument or ".", self.cwd)

    def _real(self, argument: str) -> str:
        virtual = self._virtual(argument)
        if self.root == "/":
            return virtual
        return posixpath.join(self.root, virtual.lstrip("/")).rstrip("/") or "/"

    # Information

    async def _feat(self, argument: str) -> None:
        await self.connection.write(_FEATURES.encode())

    async def _help(self, argument: str) -> None:
        await self.connection.write(_HELP.encode())

    async def _opts(self, argument: str) -> None:
        if argument.upper().startswith("UTF8"):
            await self.reply("200 Always in UTF8 mode.")
        else:
            await self.reply("501 Option not understood.")

    async def _pwd(self, argument: str) -> None:
        shown = self.cwd.replace('"', '""')
        await self.reply(f'257 "{shown}" is the current directory')

    async def _cwd(self, argument: str) -> None:
        if self._filesystem().is_dir(self._real(argument)):
            self.cwd = self._virtual(argument)
            await self.reply("250 Directory successfully changed.")
        else:
            await self.reply("550 Failed to change directory.")

    async def _cdup(self, argument: str) -> None:
        await self._cwd("..")

    async def _type(self, argument: str) -> None:
        kind = argument.strip().upper()[:1]
        if kind == "I":
            self.binary = True
            await self.reply("200 Switching to Binary mode.")
        elif kind == "A":
            self.binary = False
            await self.reply("200 Switching to ASCII mode.")
        else:
            await self.reply("500 Unrecognised TYPE command.")

    async def _size(self, argument: str) -> None:
        node = self._file(argument)
        if node is None:
            await self.reply("550 Could not get file size.")
        else:
            await self.reply(f"213 {node.size}")

    async def _mdtm(self, argument: str) -> None:
        node = self._file(argument)
        if node is None:
            await self.reply("550 Could not get file modification time.")
        else:
            await self.reply("213 " + time.strftime("%Y%m%d%H%M%S", time.gmtime(node.mtime)))

    def _file(self, argument: str) -> Node | None:
        try:
            node = self._filesystem().lookup(self._real(argument))
        except FilesystemError:
            return None
        return node if node.is_file else None

    # Data connections

    async def _pasv(self, argument: str) -> None:
        address = self._passive_address()
        if address is None or address.version != 4:
            await self.reply("425 PASV not available for this address; use EPSV.")
            return
        listener = await self._listen()
        if listener is None:
            return
        numbers = str(address).replace(".", ",")
        port = listener.port
        await self.reply(f"227 Entering Passive Mode ({numbers},{port >> 8},{port & 0xFF}).")

    async def _epsv(self, argument: str) -> None:
        if argument.strip().upper() == "ALL":
            await self.reply("200 EPSV ALL ok.")
            return
        listener = await self._listen()
        if listener is not None:
            await self.reply(f"229 Entering Extended Passive Mode (|||{listener.port}|)")

    def _passive_address(self) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
        if self.settings.passive_address is not None:
            return self.settings.passive_address
        try:
            return ipaddress.ip_address(self.connection.server.ip)
        except ValueError:
            return None

    async def _listen(self) -> PassiveListener | None:
        if self.passive is not None:
            await self.passive.close()
            self.passive = None
        listener = await PassiveListener.open(
            self.connection.server.ip,
            self.settings.passive_ports,
            self.connection.client.ip,
            self.settings.data_timeout_seconds,
        )
        if listener is None:
            await self.reply("425 Could not open passive connection.")
            return None
        self.passive = listener
        return listener

    async def _port(self, argument: str) -> None:
        """Refuse active mode. Recording a different target reveals an FTP bounce attempt."""
        target = _port_target(argument)
        if target is not None and target[0] != self.connection.client.ip:
            self.session.emit(
                EventType.EXPLOIT_ATTEMPT,
                {
                    "category": "ftp_bounce",
                    "rule_id": "ftp-port-third-party",
                    "description": "PORT or EPRT names a host other than the client (FTP bounce)",
                    "confidence": "high",
                    "location": "command",
                    "evidence": argument,
                },
            )
        await self.reply("500 Illegal PORT command.")

    async def _data_channel(self) -> DataChannel | None:
        listener = self.passive
        self.passive = None
        if listener is None:
            await self.reply("425 Use PORT or PASV first.")
            return None
        channel = await listener.accept()
        if channel is None:
            await self.reply("425 Failed to establish connection.")
        return channel

    # Transfers

    async def _list(self, argument: str) -> None:
        await self._send_listing(argument, names_only=False)

    async def _nlst(self, argument: str) -> None:
        await self._send_listing(argument, names_only=True)

    async def _send_listing(self, argument: str, *, names_only: bool) -> None:
        words = [word for word in argument.split() if not word.startswith("-")]
        target = words[0] if words else ""
        fs = self._filesystem()
        real = self._real(target)
        try:
            node = fs.lookup(real)
            entries = fs.listdir(real) if node.is_dir else [node]
        except FilesystemError:
            entries = []
        channel = await self._data_channel()
        if channel is None:
            return
        await self.reply("150 Here comes the directory listing.")
        try:
            if names_only:
                listing = "".join(f"{entry.name}\r\n" for entry in entries)
            else:
                listing = "".join(self._list_line(entry) for entry in entries)
            channel.writer.write(listing.encode("utf-8", "surrogateescape"))
            async with asyncio.timeout(self.settings.data_timeout_seconds):
                await channel.writer.drain()
        except (ConnectionError, TimeoutError):
            await self.reply("426 Failure writing network stream.")
            return
        finally:
            await channel.close()
        await self.reply("226 Directory send OK.")

    @staticmethod
    def _list_line(node: Node) -> str:
        kind = {"dir": "d", "link": "l"}.get(node.kind, "-")
        mode = kind + stat.filemode(node.mode)[1:]
        links = 2 if node.is_dir else 1
        now = time.time()
        if abs(now - node.mtime) < 182 * 86_400:
            stamp = time.strftime("%b %d %H:%M", time.gmtime(node.mtime))
        else:
            stamp = time.strftime("%b %d  %Y", time.gmtime(node.mtime))
        name = f"{node.name} -> {node.target}" if node.kind == "link" else node.name
        return f"{mode}    {links} {node.uid:<8} {node.gid:<8} {node.size:>12} {stamp} {name}\r\n"

    async def _retr(self, argument: str) -> None:
        fs = self._filesystem()
        try:
            data = fs.read(self._real(argument))
        except FilesystemError:
            await self.reply("550 Failed to open file.")
            return
        channel = await self._data_channel()
        if channel is None:
            return
        mode = "BINARY" if self.binary else "ASCII"
        name = self._virtual(argument)
        await self.reply(f"150 Opening {mode} mode data connection for {name} ({len(data)} bytes).")
        try:
            channel.writer.write(data)
            async with asyncio.timeout(self.settings.data_timeout_seconds):
                await channel.writer.drain()
        except (ConnectionError, TimeoutError):
            await self.reply("426 Failure writing network stream.")
            return
        finally:
            await channel.close()
        self.session.emit(
            EventType.FILE_DOWNLOADED,
            {"filename": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()},
        )
        await self.reply("226 Transfer complete.")

    async def _appe(self, argument: str) -> None:
        await self._stor(argument, append=True)

    async def _stor(self, argument: str, *, append: bool = False) -> None:
        if not argument.strip():
            await self.reply("553 Could not create file.")
            return
        channel = await self._data_channel()
        if channel is None:
            return
        await self.reply("150 Ok to send data.")
        limit = self.settings.max_upload_bytes
        digest = hashlib.sha256()
        kept = bytearray()
        received = 0
        failed = False
        try:
            async with asyncio.timeout(self.settings.data_timeout_seconds):
                while chunk := await channel.reader.read(DATA_READ_SIZE):
                    received += len(chunk)
                    digest.update(chunk)
                    if received > limit:
                        break
                    kept += chunk
        except (ConnectionError, TimeoutError):
            failed = True
        finally:
            await channel.close()
        truncated = received > limit or failed
        name = self._virtual(argument)
        self.session.emit(
            EventType.FILE_UPLOADED,
            {
                "filename": name,
                "size": received,
                "sha256": digest.hexdigest(),
                "truncated": truncated,
            },
            content=kept,
        )
        if received > limit:
            await self.reply("552 Requested file action aborted. Exceeded storage allocation.")
            return
        if failed:
            await self.reply("426 Failure reading network stream.")
            return
        try:
            self._filesystem().write(self._real(argument), bytes(kept), append=append)
        except FilesystemError:
            await self.reply("553 Could not create file.")
            return
        await self.reply("226 Transfer complete.")

    # Changes

    async def _dele(self, argument: str) -> None:
        try:
            self._filesystem().remove(self._real(argument))
        except FilesystemError:
            await self.reply("550 Delete operation failed.")
            return
        await self.reply("250 Delete operation successful.")

    async def _mkd(self, argument: str) -> None:
        try:
            self._filesystem().mkdir(self._real(argument))
        except FilesystemError:
            await self.reply("550 Create directory operation failed.")
            return
        shown = self._virtual(argument).replace('"', '""')
        await self.reply(f'257 "{shown}" created')

    async def _rmd(self, argument: str) -> None:
        try:
            self._filesystem().rmdir(self._real(argument))
        except FilesystemError:
            await self.reply("550 Remove directory operation failed.")
            return
        await self.reply("250 Remove directory operation successful.")

    async def _rnfr(self, argument: str) -> None:
        if self._filesystem().exists(self._real(argument)):
            self.rename_from = self._real(argument)
            await self.reply("350 Ready for RNTO.")
        else:
            await self.reply("550 RNFR command failed.")

    async def _rnto(self, argument: str) -> None:
        source, self.rename_from = self.rename_from, None
        if source is None:
            await self.reply("503 RNFR required first.")
            return
        try:
            self._filesystem().rename(source, self._real(argument))
        except FilesystemError:
            await self.reply("550 Rename failed.")
            return
        await self.reply("250 Rename successful.")

    async def _site(self, argument: str) -> None:
        command = argument.strip().upper()
        if command.startswith(("CPFR", "CPTO")):
            self.session.emit(
                EventType.EXPLOIT_ATTEMPT,
                {
                    "category": "file_copy",
                    "rule_id": "ftp-site-cpfr-cpto",
                    "description": "SITE CPFR/CPTO file copy (ProFTPD mod_copy, CVE-2015-3306)",
                    "confidence": "high",
                    "location": "command",
                    "evidence": argument,
                },
            )
        elif command.startswith("EXEC"):
            self.session.emit(
                EventType.EXPLOIT_ATTEMPT,
                {
                    "category": "command_injection",
                    "rule_id": "ftp-site-exec",
                    "description": "SITE EXEC command execution attempt",
                    "confidence": "high",
                    "location": "command",
                    "evidence": argument,
                },
            )
        await self.reply("500 Unknown SITE command.")


def _port_target(argument: str) -> tuple[str, int] | None:
    """Parse the host and port of a ``PORT`` or ``EPRT`` argument."""
    argument = argument.strip()
    match = _PORT_ARGUMENT.match(argument)
    if match is not None:
        parts = [int(part) for part in match.groups()]
        if any(part > 255 for part in parts):
            return None
        return ".".join(str(part) for part in parts[:4]), parts[4] * 256 + parts[5]
    if len(argument) > 3 and argument[0] == argument[-1]:
        fields = argument[1:-1].split(argument[0])
        if len(fields) == 3 and fields[2].isdigit():
            try:
                host = str(ipaddress.ip_address(fields[1]))
            except ValueError:
                return None
            return host, int(fields[2])
    return None


class FTPHoneypot(NetworkHoneypot):
    """FTP server over a simulated filesystem that records logins and keeps uploads."""

    metadata = PluginMetadata(
        id="ftp",
        name="FTP honeypot",
        version="0.1.0",
        description=(
            "FTP server in passive mode that records logins, commands and transfers, and "
            "keeps uploaded files in the session's simulated filesystem."
        ),
        category=PluginCategory.NETWORK,
        protocols=(ProtocolSpec(name="ftp", transport=Transport.TCP, default_port=2121),),
        interaction_levels=frozenset({InteractionLevel.APPLICATION, InteractionLevel.SYSTEM}),
        settings_model=FTPSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, FTPSettings):
            raise PluginError("FTP honeypot received settings of the wrong type")
        self._settings = context.settings
        self._profile: SystemProfile | None = None

    @property
    def interaction_level(self) -> InteractionLevel:
        return self._settings.interaction_level

    async def prepare(self) -> None:
        self._profile = await asyncio.to_thread(self._settings.load_system_profile)

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        if self._profile is None:
            raise RuntimeError("FTP honeypot is not prepared")
        await FTPSession(self._profile, self._settings, connection, session).run()
