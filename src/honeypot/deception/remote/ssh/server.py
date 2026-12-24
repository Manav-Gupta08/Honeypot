"""Per-connection SSH behaviour: authentication, sessions, SCP uploads and forwarding.

Each TCP connection gets one :class:`SSHConnectionState`, which asyncssh sees as the
connection's ``SSHServer`` object. It records every authentication attempt, runs the
shell for sessions, receives files sent with ``scp`` or SFTP and refuses (and records) port
forwarding requests.
"""

import asyncio
import contextlib
import hashlib
import posixpath
import re
import shlex
from typing import Any

from honeypot.deception.auth import is_allowed, record_login
from honeypot.deception.remote.common import open_shell
from honeypot.deception.remote.ssh._compat import asyncssh
from honeypot.deception.remote.ssh.settings import SSHSettings
from honeypot.deception.remote.ssh.sftp import VirtualSFTPServer
from honeypot.deception.shell import Shell, reads_input
from honeypot.deception.system import FilesystemError, SystemProfile, VirtualFilesystem
from honeypot.sessions.manager import Session
from honeypot.telemetry.events import EventType

MAX_PUBLIC_KEYS = 32
MAX_SCP_FILES = 100
MAX_SCP_DEPTH = 16
_SCP_FILE = re.compile(rb"^C([0-7]{4}) (\d{1,15}) ([^/\n]{1,255})\n$")
_SCP_DIRECTORY = re.compile(rb"^D([0-7]{4}) 0 ([^/\n]{1,255})\n$")
_CLIENT_NAME = re.compile(r"[^a-z0-9._-]+")
_SESSION_ERRORS = (asyncssh.Error, ConnectionError, BrokenPipeError, asyncssh.BreakReceived)


def _encode(text: str) -> bytes:
    return text.encode("utf-8", "surrogateescape")


class SSHConnectionState(asyncssh.SSHServer):
    def __init__(self, profile: SystemProfile, settings: SSHSettings, session: Session) -> None:
        self.profile = profile
        self.settings = settings
        self.session = session
        self.connection: asyncssh.SSHServerConnection | None = None
        self.username: str | None = None
        self.filesystem: VirtualFilesystem | None = None
        self.shell: Shell | None = None
        """The shell opened last. Those of one connection share their files."""
        self.sftp_servers: list[VirtualSFTPServer] = []
        self.tasks: set[asyncio.Task[Any]] = set()
        self._failures = 0
        self._keys: set[tuple[str, str]] = set()
        self._client_reported = False

    # Connection

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self.connection = conn

    def connection_lost(self, exc: Exception | None) -> None:
        if exc is None or self.session.closed:
            return
        if isinstance(exc, asyncssh.ProtocolError | asyncssh.ProtocolNotSupported):
            self.session.emit(
                EventType.PROTOCOL_VIOLATION,
                {"reason": "ssh_protocol_error", "detail": str(exc)},
            )

    def report_client(self) -> None:
        """Record the client's version string once it has been received."""
        if self._client_reported or self.connection is None:
            return
        version = self.connection.get_extra_info("client_version")
        if not version:
            return
        self._client_reported = True
        version = str(version)
        software = version.split("-", 2)[2] if version.count("-") >= 2 else version
        name = _CLIENT_NAME.sub("", software.split("_")[0].split("-")[0].lower())[:40]
        tags = [f"client:{name}"] if name and name[0].isalnum() else []
        self.session.emit(
            EventType.CLIENT_IDENTIFIED, {"software": software, "detail": version}, tags=tags
        )

    async def finish(self) -> None:
        """Stop session tasks so that nothing is reported after the session ends."""
        tasks = [task for task in self.tasks if not task.done()]
        for task in tasks:
            task.cancel()
        for task in tasks:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        for server in self.sftp_servers:
            server.finish()
        if self.shell is not None:
            self.shell.report_files()

    # Authentication

    def begin_auth(self, username: str) -> bool:
        self.report_client()
        if self.settings.banner and self.connection is not None:
            self.connection.send_auth_banner(self.settings.banner)
        return True

    def password_auth_supported(self) -> bool:
        return True

    def kbdint_auth_supported(self) -> bool:
        return False

    def public_key_auth_supported(self) -> bool:
        return True

    async def validate_password(self, username: str, password: str) -> bool:
        allowed = is_allowed(self.settings.credentials, username, password)
        if not self.session.closed:
            record_login(
                self.session,
                method="password",
                username=username,
                password=password,
                allowed=allowed,
            )
        if allowed:
            self.username = username
            return True
        self._failures += 1
        if self._failures >= self.settings.max_auth_attempts:
            self._disconnect("Too many authentication failures")
            return False
        await asyncio.sleep(self.settings.failure_delay_seconds)
        return False

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        fingerprint = key.get_fingerprint()
        if (username, fingerprint) not in self._keys:
            self._keys.add((username, fingerprint))
            if not self.session.closed:
                record_login(
                    self.session,
                    method="publickey",
                    username=username,
                    key_fingerprint=fingerprint,
                    allowed=False,
                )
            if len(self._keys) >= MAX_PUBLIC_KEYS:
                self._disconnect("Too many authentication failures")
        return False

    def _disconnect(self, reason: str) -> None:
        connection = self.connection
        if connection is not None:
            asyncio.get_running_loop().call_soon(
                connection.disconnect, asyncssh.DISC_NO_MORE_AUTH_METHODS_AVAILABLE, reason
            )

    # Forwarding

    def connection_requested(
        self, dest_host: str, dest_port: int, orig_host: str, orig_port: int
    ) -> bool:
        self._record_forwarding(
            "ssh-direct-tcpip",
            "Request to open a connection through the server (direct-tcpip)",
            f"{dest_host}:{dest_port}",
        )
        return False

    def server_requested(self, listen_host: str, listen_port: int) -> bool:
        self._record_forwarding(
            "ssh-tcpip-forward",
            "Request to listen on the server and forward connections back (tcpip-forward)",
            f"{listen_host}:{listen_port}",
        )
        return False

    def _record_forwarding(self, rule_id: str, description: str, resource: str) -> None:
        if self.session.closed:
            return
        self.session.emit(
            EventType.SERVICE_ENUMERATED,
            {
                "category": "proxy",
                "rule_id": rule_id,
                "description": description,
                "resource": resource,
            },
            tags=["ssh:forwarding"],
        )

    # Sessions

    async def run_process(self, process: asyncssh.SSHServerProcess[Any]) -> None:
        task = asyncio.current_task()
        if task is not None:
            self.tasks.add(task)
        try:
            await self._run_process(process)
        except _SESSION_ERRORS:
            pass
        finally:
            if task is not None:
                self.tasks.discard(task)
            if not process.is_closing():
                with contextlib.suppress(*_SESSION_ERRORS):
                    process.exit(0)

    async def _run_process(self, process: asyncssh.SSHServerProcess[Any]) -> None:
        if process.subsystem:
            process.stderr.write("subsystem request failed on channel 0\n")
            process.exit(1)
            return
        command = process.command
        if command is not None:
            target = _scp_sink_target(command)
            if target is not None:
                await self._receive_scp(process, command, target)
                return
            shell = self._shell(process, interactive=False)
            if process.term_type is None and reads_input(command):
                content, details = await self._read_input(process.stdin)
                output, status = shell.execute(command, content)
                # What the command wrote to a file unchanged is recorded with that file.
                if content and not self.session.closed and not shell.fs.wrote(content):
                    self.session.emit(
                        EventType.FILE_UPLOADED, details, tags=["ssh:input"], content=content
                    )
            else:
                output, status = shell.execute(command)
            process.stdout.write(output.decode("utf-8", "surrogateescape"))
            process.exit(status)
            return
        if process.term_type:
            await self._interactive(process)
        else:
            await self._batch(process)

    async def _read_input(
        self, reader: "asyncssh.SSHReader[str]"
    ) -> tuple[bytes, dict[str, object]]:
        """What a client sends to a command, as in ``ssh host 'cat > file' < file``.

        Returns the part within ``max_upload_bytes``, and a description of all of it.
        """
        limit = self.settings.max_upload_bytes
        digest = hashlib.sha256()
        received = 0
        kept = bytearray()
        while text := await reader.read(65_536):
            chunk = _encode(text)
            digest.update(chunk)
            received += len(chunk)
            kept += chunk[: max(0, limit - len(kept))]
        return bytes(kept), {
            "size": received,
            "sha256": digest.hexdigest(),
            "truncated": received > limit,
        }

    def sftp_server(self, channel: "asyncssh.SSHServerChannel[bytes]") -> VirtualSFTPServer:
        def open_files() -> tuple[VirtualFilesystem, str]:
            shell = self._open_shell(interactive=False, environment={})
            return shell.fs, shell.home

        server = VirtualSFTPServer(
            channel,
            profile=self.profile,
            filesystem=open_files,
            session=self.session,
            max_upload_bytes=self.settings.max_upload_bytes,
        )
        self.sftp_servers.append(server)
        return server

    def _shell(self, process: asyncssh.SSHServerProcess[Any], *, interactive: bool) -> Shell:
        source = self.session.source
        destination = self.session.destination
        environment = {
            "SSH_CLIENT": f"{source.ip} {source.port} {destination.port}",
            "SSH_CONNECTION": f"{source.ip} {source.port} {destination.ip} {destination.port}",
        }
        if interactive:
            environment["SSH_TTY"] = "/dev/pts/0"
            environment["TERM"] = process.term_type or "xterm"
        return self._open_shell(interactive=interactive, environment=environment)

    def _open_shell(self, *, interactive: bool, environment: dict[str, str]) -> Shell:
        shell = open_shell(
            self.profile,
            self.settings,
            self.session,
            self.username or "root",
            interactive=interactive,
            environment=environment,
            filesystem=self.filesystem,
        )
        # A loader may write a file with many commands, so files are reported at the end.
        shell.defers_files = True
        self.filesystem = shell.fs
        self.shell = shell
        return shell

    async def _interactive(self, process: asyncssh.SSHServerProcess[Any]) -> None:
        shell = self._shell(process, interactive=True)
        motd = self.profile.motd(now=self.session.started_at.timestamp(), users=1)
        process.stdout.write(motd)
        prompt = True
        while True:
            if prompt:
                process.stdout.write(shell.prompt())
            prompt = True
            try:
                line = await process.stdin.readline()
            except asyncssh.BreakReceived:
                process.stdout.write("^C\n")
                shell.cancel_prompt()
                _set_echo(process, True)
                continue
            except (asyncssh.TerminalSizeChanged, asyncssh.SignalReceived):
                prompt = False
                continue
            if not line:
                process.stdout.write("logout\n")
                break
            output = shell.feed(line.rstrip("\r\n"))
            process.stdout.write(output.data.decode("utf-8", "surrogateescape"))
            _set_echo(process, output.echo)
            if output.exited:
                break
        process.exit(shell.status)

    async def _batch(self, process: asyncssh.SSHServerProcess[Any]) -> None:
        """Run commands sent on a session without a terminal, as ``ssh host < script`` does."""
        shell = self._shell(process, interactive=False)
        while True:
            line = await process.stdin.readline()
            if not line:
                break
            output = shell.feed(line.rstrip("\r\n"))
            process.stdout.write(output.data.decode("utf-8", "surrogateescape"))
            if output.exited:
                break
        process.exit(shell.status)

    async def _receive_scp(
        self, process: asyncssh.SSHServerProcess[Any], command: str, target: str
    ) -> None:
        """Act as the receiving end of ``scp`` and record every file sent."""
        _use_bytes(process)
        shell = self._shell(process, interactive=False)
        fs = shell.fs
        if not self.session.closed:
            self.session.emit(
                EventType.COMMAND_EXECUTED,
                {"command": command, "working_directory": shell.cwd},
                tags=["command:upload"],
            )
        reader, writer = process.stdin, process.stdout
        base = fs.absolute(target, shell.cwd)
        directories: list[str] = []
        files = 0
        writer.write(b"\0")
        while files < MAX_SCP_FILES:
            line = await reader.readline()
            if not line:
                break
            if line.startswith(b"T"):
                writer.write(b"\0")
                continue
            if line == b"E\n":
                if directories:
                    directories.pop()
                writer.write(b"\0")
                continue
            folder = _scp_folder(fs, base, directories)
            match = _SCP_DIRECTORY.match(line)
            if match is not None and len(directories) < MAX_SCP_DEPTH:
                name = match.group(2).decode("utf-8", "surrogateescape")
                path = posixpath.join(folder, name) if directories or fs.is_dir(base) else base
                with contextlib.suppress(FilesystemError):
                    fs.mkdir(path, parents=True)
                directories.append(path)
                writer.write(b"\0")
                continue
            match = _SCP_FILE.match(line)
            if match is None:
                writer.write(b"\x01scp: protocol error: unexpected <newline>\n")
                break
            files += 1
            size = int(match.group(2))
            name = match.group(3).decode("utf-8", "surrogateescape")
            path = posixpath.join(folder, name) if directories or fs.is_dir(base) else base
            writer.write(b"\0")
            complete = await self._receive_file(reader, fs, path, size, int(match.group(1), 8))
            if not complete:
                break
            if await reader.read(1) != b"\0":
                break
            writer.write(b"\0")
        process.exit(0)

    async def _receive_file(
        self,
        reader: "asyncssh.SSHReader[bytes]",
        fs: VirtualFilesystem,
        path: str,
        size: int,
        mode: int,
    ) -> bool:
        limit = self.settings.max_upload_bytes
        digest = hashlib.sha256()
        kept = bytearray()
        remaining = size
        while remaining:
            chunk = await reader.read(min(remaining, 65_536))
            if not chunk:
                break
            remaining -= len(chunk)
            digest.update(chunk)
            if len(kept) < limit:
                kept += chunk[: limit - len(kept)]
        received = size - remaining
        truncated = received > limit
        if not self.session.closed:
            self.session.emit(
                EventType.FILE_UPLOADED,
                {
                    "filename": path,
                    "size": received,
                    "sha256": digest.hexdigest(),
                    "truncated": truncated or bool(remaining),
                },
                tags=["ssh:scp"],
                content=kept,
            )
        if not remaining and not truncated:
            with contextlib.suppress(FilesystemError):
                fs.write(path, bytes(kept), mode=mode & 0o777)
                fs.forget_written(path)  # already recorded above
        return not remaining


def _use_bytes(process: asyncssh.SSHServerProcess[Any]) -> None:
    """Switch a session to bytes, as asyncssh itself does for SFTP sessions."""
    process.channel.set_encoding(None)
    process._encoding = None


def _set_echo(process: asyncssh.SSHServerProcess[Any], echo: bool) -> None:
    set_echo = getattr(process.channel, "set_echo", None)
    if set_echo is not None:
        set_echo(echo)


def _scp_sink_target(command: str) -> str | None:
    """Return the target of ``scp -t TARGET`` (the receiving side), or ``None``."""
    try:
        words = shlex.split(command)
    except ValueError:
        return None
    if len(words) < 3 or words[0] not in ("scp", "/usr/bin/scp"):
        return None
    options = [word for word in words[1:-1] if word.startswith("-")]
    if not any("t" in option[1:] for option in options):
        return None
    return words[-1]


def _scp_folder(fs: VirtualFilesystem, base: str, directories: list[str]) -> str:
    if directories:
        return directories[-1]
    return base if fs.is_dir(base) else posixpath.dirname(base)
