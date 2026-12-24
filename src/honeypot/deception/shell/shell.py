"""The shell emulator: runs command lines against a simulated system.

A :class:`Shell` belongs to one session. It owns a private copy of the profile's
filesystem, the environment, the working directory and the history. Nothing it does
reaches the host: there are no subprocesses, no real file access and no network
access. Every input line is reported through the ``on_command`` callback together
with tags that classify what the line tried to do.
"""

import posixpath
import random
import re
import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
from fnmatch import fnmatchcase

from honeypot.deception.shell.arithmetic import ArithmeticError_, evaluate
from honeypot.deception.shell.parser import (
    AndOr,
    Arithmetic,
    Command,
    Literal_,
    Redirection,
    ShellSyntaxError,
    Substitution,
    Variable,
    Word,
    parse,
)
from honeypot.deception.system.filesystem import FilesystemError, VirtualFilesystem
from honeypot.deception.system.profile import Account, SystemProfile

MAX_TERMINAL_OUTPUT = 64 * 1024
"""Most bytes one input line may print."""
MAX_GENERATED_OUTPUT = 1024 * 1024
"""Most bytes all commands of one input line may produce, piped output included."""
MAX_STEPS = 2048
"""Most commands one input line may run, including scripts and substitutions."""
MAX_DEPTH = 3
"""Deepest nesting of command substitutions and scripts."""
MAX_SCRIPT_LINES = 256
MAX_HISTORY = 1000
MAX_GLOB_MATCHES = 1024
MAX_REPORTED_FILES = 64
"""Most files reported at once that were written on one filesystem."""

# Changing a password rewrites these. The command that did it says more than the file.
_ACCOUNT_FILES = frozenset({"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"})

DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]{0,63})=")
_ACCOUNT_NAME = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_GLOB = re.compile(r"[*?\[]")
_SKIPPED_KEYWORDS = frozenset({"if", "then", "else", "elif", "do", "while", "until", "!", "{"})
_CLOSING_KEYWORDS = frozenset({"fi", "done", "esac", "}"})
_HEADER_KEYWORDS = frozenset({"for", "case", "select", "function"})
_LOOP_KEYWORDS = frozenset({"for", "while", "until", "select"})
_PARAMETER = re.compile(
    r"\$(?:\{([A-Za-z_][A-Za-z0-9_]{0,63}|[?$#!0-9])\}|([A-Za-z_][A-Za-z0-9_]{0,63}|[?$#!0-9]))"
)


@dataclass(frozen=True)
class CommandRecord:
    """One line the attacker entered, or one line of a script the shell ran."""

    command: str
    working_directory: str
    tags: tuple[str, ...]
    prompt: str | None = None
    """Set when the line answered a prompt, such as ``New password:``."""


@dataclass(frozen=True)
class ShellOutput:
    data: bytes
    echo: bool = True
    """Whether the next line should be echoed. False while a password is typed."""
    exited: bool = False


class OutputLimitError(Exception):
    """The line produced more output than allowed."""


class StepLimitError(Exception):
    """The line ran more commands than allowed."""


class _ExpansionError(Exception):
    """An expansion failed; the command is not run, as in bash."""


class ExitShell(Exception):
    def __init__(self, status: int) -> None:
        super().__init__(status)
        self.status = status


@dataclass
class Invocation:
    """What a command receives when it runs."""

    shell: "Shell"
    args: list[str]
    stdin: bytes = b""
    stdout: bytearray = field(default_factory=bytearray)
    stderr: bytearray = field(default_factory=bytearray)
    piped_input: bool = False
    depth: int = 0

    @property
    def name(self) -> str:
        return self.args[0]

    @property
    def fs(self) -> VirtualFilesystem:
        return self.shell.fs

    @property
    def cwd(self) -> str:
        return self.shell.cwd

    def out(self, data: str | bytes) -> None:
        encoded = data if isinstance(data, bytes) else encode(data)
        self.shell.charge_output(len(encoded))
        self.stdout += encoded

    def err(self, data: str | bytes) -> None:
        encoded = data if isinstance(data, bytes) else encode(data)
        self.shell.charge_output(len(encoded))
        self.stderr += encoded

    def fail(self, message: str, status: int = 1) -> int:
        self.err(f"{self.name}: {message}\n")
        return status

    def fs_error(self, error: FilesystemError, action: str = "") -> int:
        prefix = f"{action} " if action else ""
        return self.fail(f"{prefix}'{error.path}': {error.message}")

    def text(self) -> str:
        return decode(self.stdin)

    def tag(self, *tags: str) -> None:
        self.shell.tags.update(tags)


CommandFunction = Callable[[Invocation], int]


@dataclass(frozen=True)
class ContainerHost:
    """The simulated machine that runs a simulated container."""

    profile: SystemProfile
    filesystem: VirtualFilesystem
    reachable: bool
    """Whether the container is privileged enough to use the disks of the host."""
    shows_processes: bool = False
    """Whether process 1 is the one of the host and not that of the container."""


def encode(text: str) -> bytes:
    return text.encode("utf-8", "surrogateescape")


def decode(data: bytes) -> str:
    return data.decode("utf-8", "surrogateescape")


class Shell:
    """A bash-like shell over a :class:`SystemProfile`."""

    def __init__(
        self,
        profile: SystemProfile,
        *,
        username: str = "root",
        interactive: bool = True,
        client_address: str = "",
        environment: dict[str, str] | None = None,
        on_command: Callable[[CommandRecord], None] | None = None,
        on_file: Callable[[str, bytes], None] | None = None,
        max_bytes: int = 8 * 1024 * 1024,
        max_files: int = 2000,
        filesystem: VirtualFilesystem | None = None,
        host: ContainerHost | None = None,
        now: Callable[[], float] = time.time,
    ) -> None:
        from honeypot.deception.shell.commands import COMMANDS, MISSING_COMMANDS

        self.profile = profile
        self.host = host
        """The machine around this one, for the shell of a container."""
        self.interactive = interactive
        self.client_address = client_address
        self.tty = "pts/0" if interactive else ""
        self.ash = profile.definition.busybox is not None
        """Whether this is BusyBox's shell on an embedded system rather than bash."""
        self.now = now
        self._commands = COMMANDS
        self._missing = MISSING_COMMANDS
        self._on_command = on_command
        self._on_file = on_file
        self.defers_files = False
        """Whether files are only reported when asked for, not after each :meth:`execute`."""
        self.account = self._account(username)
        if filesystem is None:
            self.fs = profile.filesystem.clone(uid=self.account.uid)
            self.fs.max_bytes = max_bytes
            self.fs.max_new_nodes = max_files
            self._prepare_account()
        else:
            # Shells of one connection share a filesystem, as processes of one host do.
            self.fs = filesystem
            self.fs.uid = self.account.uid
        self._filesystems = [self.fs] if host is None else [self.fs, host.filesystem]
        self.home = self.account.home
        self.cwd = self.home if self.fs.is_dir(self.home) else "/"
        self.random = random.Random()
        self.pid = (profile.processes[-1].pid if profile.processes else 1000) + self.random.randint(
            200, 900
        )
        self._next_pid = self.pid + 1
        self.started = now()
        self.status = 0
        self.history: list[str] = []
        self.aliases: dict[str, str] = {}
        self.crontab: str | None = None
        self.variables: dict[str, str] = {
            "HOME": self.home,
            "USER": self.account.name,
            "LOGNAME": self.account.name,
            "SHELL": "/bin/bash",
            "PATH": DEFAULT_PATH + (":/usr/games:/usr/local/games:/snap/bin"),
            "PWD": self.cwd,
            "LANG": "C.UTF-8",
            "TERM": "xterm-256color",
            "SHLVL": "1",
            "MAIL": f"/var/mail/{self.account.name}",
            "HOSTNAME": profile.hostname,
            "HISTFILE": f"{self.home}/.bash_history",
            "PS1": r"\u@\h:\w\$ ",
            "IFS": " \t\n",
        }
        self.exported = {
            "HOME",
            "USER",
            "LOGNAME",
            "SHELL",
            "PATH",
            "PWD",
            "LANG",
            "TERM",
            "SHLVL",
            "MAIL",
        }
        if self.ash:
            self.variables["SHELL"] = self.account.shell
            self.variables["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
            self.variables["HISTFILE"] = f"{self.home}/.ash_history"
            self.variables["PS1"] = r"\w \$ "
            for name in ("LANG", "MAIL", "HOSTNAME"):
                del self.variables[name]
                self.exported.discard(name)
        for name, value in (environment or {}).items():
            self.variables[name] = value
            self.exported.add(name)
        self.tags: set[str] = set()
        self.exited = False
        self._pending: PromptHandler | None = None
        self._terminal = bytearray()
        self._generated = 0
        self._steps = 0
        self._jobs = 0

    # Identity

    @property
    def username(self) -> str:
        return self.account.name

    @property
    def uid(self) -> int:
        return self.account.uid

    @property
    def is_root(self) -> bool:
        return self.account.uid == 0

    def _account(self, username: str) -> Account:
        existing = self.profile.account(username)
        if existing is not None:
            return existing
        name = username if _ACCOUNT_NAME.match(username) else "user"
        existing = self.profile.account(name)
        if existing is not None:
            return existing
        uid = 1001
        while self.profile.account_by_uid(uid) is not None:
            uid += 1
        return Account.model_validate(
            {
                "name": name,
                "uid": uid,
                "gid": uid,
                "gecos": f"{name},,,",
                "home": f"/home/{name}",
                "shell": "/bin/sh" if self.ash else "/bin/bash",
                "login": True,
            }
        )

    def _prepare_account(self) -> None:
        """Give an account that the profile does not define a home and passwd entry."""
        account = self.account
        if self.profile.account(account.name) is not None:
            return
        uid = self.fs.uid
        self.fs.uid = 0
        try:
            line = (
                f"{account.name}:x:{account.uid}:{account.gid}:{account.gecos}:"
                f"{account.home}:{account.shell}\n"
            )
            self.fs.write("/etc/passwd", encode(line), append=True)
            self.fs.write("/etc/group", encode(f"{account.name}:x:{account.gid}:\n"), append=True)
            self.fs.mkdir(account.home, parents=True)
            home = self.fs.lookup(account.home)
            home.uid, home.gid = account.uid, account.gid
            for name in (".bashrc", ".profile", ".bash_logout"):
                source = f"/etc/skel/{name}"
                if self.fs.exists(source):
                    node = self.fs.write(f"{account.home}/{name}", self.fs.read(source))
                    node.uid, node.gid = account.uid, account.gid
        finally:
            self.fs.uid = uid
            self.fs.bytes_written = 0
            self.fs.nodes_created = 0
            self.fs.take_written()

    def group_name(self) -> str:
        return (
            self.profile.group_name(self.account.gid)
            if self.profile.account(self.account.name)
            else self.account.name
        )

    def new_pid(self) -> int:
        self._next_pid += self.random.randint(1, 7)
        return self._next_pid

    # Prompt

    def prompt(self) -> str:
        if self._pending is not None:
            return ""
        if self.ash:
            return f"{self.display_path(self.cwd)} {'#' if self.is_root else '$'} "
        return f"{self.username}@{self.profile.hostname}:{self.display_path(self.cwd)}" + (
            "# " if self.is_root else "$ "
        )

    def display_path(self, path: str) -> str:
        home = self.home.rstrip("/")
        if home and (path == home or path.startswith(home + "/")):
            return "~" + path[len(home) :]
        return path

    # Running input

    def feed(self, line: str) -> ShellOutput:
        """Handle one line typed at the terminal."""
        self._reset_line()
        pending = self._pending
        if pending is not None:
            self._pending = None
            prompt = pending.prompt
            with suppress(OutputLimitError, StepLimitError):
                pending.handle(self, line)
            self._record(line, prompt=prompt, tags=pending.tags)
            return self._result()
        command = line.strip()
        if command:
            self._remember(command)
            self._run_top(command)
        return self._result()

    def execute(self, command: str, stdin: bytes = b"") -> tuple[bytes, int]:
        """Run a command that was passed without a terminal, as ``ssh host cmd`` does."""
        self._reset_line()
        self._run_top(command, stdin)
        if not self.defers_files:
            self.report_files()
        return bytes(self._terminal), self.status

    def report_files(self) -> None:
        """Pass the files written since the last call to ``on_file``.

        Whoever feeds a shell line by line calls this at the end, when files that were
        written piece by piece are complete.
        """
        for filesystem in self._filesystems:
            for path, data in filesystem.take_written()[:MAX_REPORTED_FILES]:
                known = not data or data == self.profile.binary or path in _ACCOUNT_FILES
                if not known and self._on_file is not None:
                    self._on_file(path, data)

    def _reset_line(self) -> None:
        self._terminal = bytearray()
        self._generated = 0
        self._steps = 0
        self.tags = set()

    def _result(self) -> ShellOutput:
        return ShellOutput(
            data=bytes(self._terminal),
            echo=self._pending is None or self._pending.echo,
            exited=self.exited,
        )

    def _remember(self, command: str) -> None:
        self.history.append(command)
        del self.history[:-MAX_HISTORY]

    def _run_top(self, command: str, stdin: bytes = b"") -> None:
        cwd = self.cwd
        try:
            self.run(command, stdout=self._terminal, stderr=self._terminal, stdin=stdin, depth=0)
        except ExitShell as exit_:
            self.status = exit_.status
            self.exited = True
        except OutputLimitError:
            self.status = 1
        except StepLimitError:
            self.status = 1
        self._record(command, cwd=cwd, tags=self.tags)

    def _record(
        self, command: str, *, cwd: str | None = None, tags: set[str], prompt: str | None = None
    ) -> None:
        if self._on_command is None:
            return
        self._on_command(
            CommandRecord(
                command=command,
                working_directory=cwd or self.cwd,
                tags=tuple(sorted(tags)),
                prompt=prompt,
            )
        )

    def set_pending(self, handler: "PromptHandler") -> None:
        self._pending = handler

    def cancel_prompt(self) -> None:
        """Abandon a command waiting for input, as Ctrl-C does."""
        self._pending = None

    def respond(self, text: str) -> None:
        """Write directly to the terminal, for prompt handlers."""
        self._write(self._terminal, text)

    def charge_output(self, size: int) -> None:
        self._generated += size
        if self._generated > MAX_GENERATED_OUTPUT:
            raise OutputLimitError

    # Execution

    def run(
        self,
        source: str,
        *,
        stdout: bytearray,
        stderr: bytearray,
        stdin: bytes = b"",
        depth: int,
    ) -> int:
        """Parse and run ``source``, writing to the given buffers. Returns the status."""
        try:
            lists = parse(source)
        except ShellSyntaxError as error:
            self._write(stderr, f"{self.error_prefix()}: {error}\n")
            self.status = 2
            return 2
        self._run_lists(lists, stdout, stderr, stdin, depth)
        return self.status

    def _run_lists(
        self, lists: list[AndOr], stdout: bytearray, stderr: bytearray, stdin: bytes, depth: int
    ) -> None:
        index = 0
        while index < len(lists):
            if self._pending is not None:
                break
            header = _for_header(lists[index])
            if header is None:
                self._run_and_or(lists[index], stdout, stderr, stdin, depth)
                index += 1
                continue
            end = _loop_end(lists, index)
            if end is None:
                message = "syntax error: unexpected end of file"
                self._write(stderr, f"{self.error_prefix()}: {message}\n")
                self.status = 2
                return
            self._run_loop(header, lists[index + 1 : end], lists[end], stdout, stderr, stdin, depth)
            index = end + 1

    def _run_loop(
        self,
        header: list[Word],
        body: list[AndOr],
        closing: AndOr,
        stdout: bytearray,
        stderr: bytearray,
        stdin: bytes,
        depth: int,
    ) -> None:
        """Run a ``for`` loop; ``closing`` is the list that starts with its ``done``."""
        done, *rest = closing.pipelines[0].commands
        if not done.redirections and not rest:
            self._run_for(header, body, stdout, stderr, stdin, depth)
        else:
            # ``done > file`` or ``done | sort``: the loop's output goes on from there.
            captured = bytearray()
            self._run_for(header, body, captured, stderr, stdin, depth)
            output = stdout if not rest else bytearray()
            if done.redirections:
                try:
                    plan = self._redirections(done.redirections, depth, stderr)
                except _ExpansionError:
                    plan = None
                if plan is None:
                    self.status = 1
                else:
                    self._deliver(plan, bytes(captured), b"", output, stderr)
            else:
                self._write(output, bytes(captured))
            if rest and self._pending is None:
                self.status = self._run_pipeline(
                    rest, stdout, stderr, bytes(output), depth, piped=True
                )
        status = self.status
        for operator, pipeline in zip(closing.operators, closing.pipelines[1:], strict=True):
            if self.exited or self._pending is not None:
                return
            if (operator == "&&") == (status == 0):
                status = self._run_pipeline(pipeline.commands, stdout, stderr, stdin, depth)
        self.status = status

    def _run_for(
        self,
        header: list[Word],
        body: list[AndOr],
        stdout: bytearray,
        stderr: bytearray,
        stdin: bytes,
        depth: int,
    ) -> None:
        name = header[1].literal
        if name is None or not _ASSIGNMENT.match(name + "="):
            message = f"`{header[1].source}': not a valid identifier"
            self._write(stderr, f"{self.error_prefix()}: {message}\n")
            self.status = 1
            return
        values: list[str] = []
        try:
            for word in header[3:]:
                values.extend(self.expand(word, depth, stderr))
        except _ExpansionError:
            self.status = 1
            return
        self.status = 0
        for value in values:
            self.variables[name] = value
            self._run_lists(body, stdout, stderr, stdin, depth)
            if self._pending is not None:
                return

    def error_prefix(self) -> str:
        if self.ash:
            return "-sh" if self.interactive else "sh"
        return "-bash" if self.interactive else "bash: line 1"

    def _write(self, target: bytearray, data: str | bytes) -> None:
        encoded = data if isinstance(data, bytes) else encode(data)
        if target is self._terminal:
            room = MAX_TERMINAL_OUTPUT - len(target)
            if room <= 0:
                raise OutputLimitError
            target += encoded[:room]
            if len(encoded) > room:
                raise OutputLimitError
            return
        self.charge_output(len(encoded))
        target += encoded

    def _run_and_or(
        self, and_or: AndOr, stdout: bytearray, stderr: bytearray, stdin: bytes, depth: int
    ) -> None:
        if and_or.background and self.interactive and depth == 0:
            self._jobs += 1
            self._write(stderr, f"[{self._jobs}] {self.new_pid()}\n")
        status = self._run_pipeline(and_or.pipelines[0].commands, stdout, stderr, stdin, depth)
        for operator, pipeline in zip(and_or.operators, and_or.pipelines[1:], strict=True):
            if self.exited or self._pending is not None:
                return
            if (operator == "&&") == (status == 0):
                status = self._run_pipeline(pipeline.commands, stdout, stderr, stdin, depth)
        self.status = status

    def _run_pipeline(
        self,
        commands: list[Command],
        stdout: bytearray,
        stderr: bytearray,
        stdin: bytes,
        depth: int,
        *,
        piped: bool = False,
    ) -> int:
        data = stdin
        status = 0
        for index, command in enumerate(commands):
            last = index == len(commands) - 1
            output = stdout if last else bytearray()
            status = self._run_command(
                command, output, stderr, data, depth, piped=piped or index > 0 or bool(stdin)
            )
            self.status = status
            if not last:
                data = bytes(output)
            if self._pending is not None:
                break
        return status

    def _run_command(
        self,
        command: Command,
        stdout: bytearray,
        stderr: bytearray,
        stdin: bytes,
        depth: int,
        *,
        piped: bool,
    ) -> int:
        self._steps += 1
        if self._steps > MAX_STEPS:
            raise StepLimitError
        try:
            return self._run_simple(command, stdout, stderr, stdin, depth, piped=piped)
        except _ExpansionError:
            return 1

    def _run_simple(
        self,
        command: Command,
        stdout: bytearray,
        stderr: bytearray,
        stdin: bytes,
        depth: int,
        *,
        piped: bool,
    ) -> int:
        words = list(command.words)
        while words and words[0].literal in _SKIPPED_KEYWORDS | _CLOSING_KEYWORDS:
            words.pop(0)
        if words and words[0].literal in _HEADER_KEYWORDS:
            self._loop_header(words, depth, stderr)
            return 0
        assignments: list[tuple[str, Word]] = []
        while words:
            assignment = _split_assignment(words[0])
            if assignment is None:
                break
            assignments.append(assignment)
            words.pop(0)
        args: list[str] = []
        for word in words:
            args.extend(self.expand(word, depth, stderr))
        if not args:
            for name, value in assignments:
                self.variables[name] = self.expand_single(value, depth, stderr)
            if command.redirections:
                plan = self._redirections(command.redirections, depth, stderr)
                if plan is None:
                    return 1
                self._deliver(plan, b"", b"", stdout, stderr)
            return 0
        plan = self._redirections(command.redirections, depth, stderr)
        if plan is None:
            return 1
        if plan.stdin is not None:
            stdin = plan.stdin
            piped = True
        invocation = Invocation(self, args, stdin, piped_input=piped, depth=depth)
        try:
            status = self.dispatch(invocation)
        finally:
            self._deliver(plan, bytes(invocation.stdout), bytes(invocation.stderr), stdout, stderr)
        return status

    def _loop_header(self, words: list[Word], depth: int, stderr: bytearray) -> None:
        """Bind the variable of a ``for NAME in WORDS`` that cannot run as a loop.

        Such a header appears inside a pipeline or and-or list; its body runs once,
        seeing the first word.
        """
        if len(words) < 4 or words[0].literal != "for" or words[2].literal != "in":
            return
        name = words[1].literal
        if name is None or not _ASSIGNMENT.match(name + "="):
            return
        values = self.expand(words[3], depth, stderr)
        self.variables[name] = values[0] if values else ""

    def dispatch(self, invocation: Invocation) -> int:
        """Run the command named by ``invocation.args[0]``."""
        from honeypot.deception.shell.commands.base import classify

        name = invocation.args[0]
        if name in self.aliases and invocation.depth < MAX_DEPTH:
            expanded = self.aliases[name] + " " + " ".join(_quote(a) for a in invocation.args[1:])
            return self.run(
                expanded,
                stdout=invocation.stdout,
                stderr=invocation.stderr,
                stdin=invocation.stdin,
                depth=invocation.depth + 1,
            )
        classify(invocation)
        builtin = self._commands.get(name)
        if builtin is not None and builtin.builtin:
            return builtin.function(invocation)
        if "/" in name:
            return self._run_path(invocation, name)
        path = self.which(name)
        if path is None:
            if self.ash:
                invocation.err(f"{self.error_prefix()}: {name}: not found\n")
            elif name in self._missing:
                invocation.err(self._missing[name])
            elif self.interactive:
                invocation.err(f"{name}: command not found\n")
            else:
                invocation.err(f"{self.error_prefix()}: {name}: command not found\n")
            invocation.tag("command:unknown")
            return 127
        return self._run_path(invocation, path)

    def _run_path(self, invocation: Invocation, path: str) -> int:
        shown = invocation.args[0]
        prefix = self.error_prefix()
        try:
            node = self.fs.lookup(path, self.cwd)
        except FilesystemError as error:
            message = "not found" if self.ash and error.code == "ENOENT" else error.message
            invocation.err(f"{prefix}: {shown}: {message}\n")
            return 126 if error.code == "EACCES" else 127
        if node.is_dir:
            reason = "Permission denied" if self.ash else "Is a directory"
            invocation.err(f"{prefix}: {shown}: {reason}\n")
            return 126
        if not node.executable or not self.fs._may(node, 0o1):
            invocation.err(f"{prefix}: {shown}: Permission denied\n")
            return 126
        name = posixpath.basename(path)
        if node.data == self.profile.binary:
            command = self._commands.get(name)
            if command is None:
                return 0
            invocation.args[0] = name
            return command.function(invocation)
        if node.data.startswith(b"\x7fELF") or b"\0" in node.data[:512]:
            invocation.tag("command:execution")
            invocation.err(f"{prefix}: {shown}: cannot execute binary file: Exec format error\n")
            return 126
        invocation.tag("command:execution")
        return self.run_script(decode(node.data), invocation, path)

    def run_script(self, text: str, invocation: Invocation, origin: str) -> int:
        """Run ``text`` line by line as a shell script, reporting each line."""
        if invocation.depth >= MAX_DEPTH:
            return 0
        status = 0
        saved = self.tags
        try:
            for line in text.splitlines()[:MAX_SCRIPT_LINES]:
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                self.tags = {"command:script"}
                cwd = self.cwd
                try:
                    status = self.run(
                        stripped,
                        stdout=invocation.stdout,
                        stderr=invocation.stderr,
                        stdin=b"",
                        depth=invocation.depth + 1,
                    )
                except ExitShell as exit_:
                    status = exit_.status
                    self._record(stripped, cwd=cwd, tags=self.tags)
                    break
                self._record(stripped, cwd=cwd, tags=self.tags)
                saved |= self.tags - {"command:script"}
        finally:
            self.tags = saved
        return status

    # Other roots

    def switch_root(self, filesystem: VirtualFilesystem, cwd: str = "/") -> None:
        """Run what follows with another root directory, as ``chroot`` and ``nsenter`` do."""
        host = self.host
        if host is not None and filesystem.root.children is host.filesystem.root.children:
            self.profile = host.profile
            self.ash = host.profile.definition.busybox is not None
        self.fs = filesystem
        self.cwd = cwd

    def run_in_root(self, filesystem: VirtualFilesystem, invocation: Invocation) -> int:
        """Run a command with another root directory and return to the old one."""
        profile, ash, fs, cwd = self.profile, self.ash, self.fs, self.cwd
        self.switch_root(filesystem)
        try:
            return self.dispatch(invocation)
        finally:
            fs.bytes_written += filesystem.bytes_written
            fs.nodes_created += filesystem.nodes_created
            self.profile, self.ash, self.fs, self.cwd = profile, ash, fs, cwd

    def which(self, name: str) -> str | None:
        for folder in self.variables.get("PATH", DEFAULT_PATH).split(":"):
            if not folder.startswith("/"):
                continue
            candidate = posixpath.join(folder, name)
            try:
                node = self.fs.lookup(candidate)
            except FilesystemError:
                continue
            if node.is_file and node.executable:
                return candidate
        return None

    # Expansion

    def expand(self, word: Word, depth: int, stderr: bytearray) -> list[str]:
        """Expand a word into fields: parameters, substitutions, splitting and globs."""
        literal = word.literal
        if literal is not None:
            text = self._tilde(literal)
            if _GLOB.search(text):
                return self._glob(text)
            return [text]
        fields: list[str] = []
        current: list[str] = []
        started = False
        separators = self.variables.get("IFS", " \t\n")
        for index, segment in enumerate(word.segments):
            if isinstance(segment, Literal_):
                text = segment.text
                if index == 0 and not segment.quoted:
                    text = self._tilde(text)
                current.append(text)
                started = True
                continue
            value = self._segment_value(segment, depth, stderr)
            if segment.quoted:
                current.append(value)
                started = True
                continue
            parts = _split(value, separators)
            if not parts:
                if value and any(char in separators for char in value) and started:
                    fields.append("".join(current))
                    current, started = [], False
                continue
            if value[:1] in separators and started:
                fields.append("".join(current))
                current = []
            current.append(parts[0])
            started = True
            for part in parts[1:]:
                fields.append("".join(current))
                current = [part]
            if value[-1:] in separators:
                fields.append("".join(current))
                current, started = [], False
        if started:
            fields.append("".join(current))
        return fields

    def expand_single(self, word: Word, depth: int, stderr: bytearray) -> str:
        """Expand a word without splitting or globbing, as for assignments."""
        parts: list[str] = []
        for index, segment in enumerate(word.segments):
            if isinstance(segment, Literal_):
                parts.append(
                    self._tilde(segment.text) if index == 0 and not segment.quoted else segment.text
                )
            else:
                parts.append(self._segment_value(segment, depth, stderr))
        return "".join(parts)

    def _segment_value(
        self, segment: Variable | Substitution | Arithmetic, depth: int, stderr: bytearray
    ) -> str:
        if isinstance(segment, Variable):
            return self.variable(segment.name)
        if isinstance(segment, Arithmetic):
            return self._arithmetic(segment.expression, stderr)
        if depth >= MAX_DEPTH:
            return ""
        captured = bytearray()
        self.run(segment.source, stdout=captured, stderr=stderr, depth=depth + 1)
        return decode(bytes(captured)).rstrip("\n")

    def _arithmetic(self, expression: str, stderr: bytearray) -> str:
        text = _PARAMETER.sub(
            lambda match: self.variable(match.group(1) or match.group(2)), expression
        )
        try:
            return str(evaluate(text, self.variable))
        except ArithmeticError_ as error:
            self._write(stderr, f"{self.error_prefix()}: {error}\n")
            raise _ExpansionError from None

    def variable(self, name: str) -> str:
        special: dict[str, Callable[[], str]] = {
            "?": lambda: str(self.status),
            "$": lambda: str(self.pid),
            "#": lambda: "0",
            "@": lambda: "",
            "*": lambda: "",
            "!": lambda: str(self._next_pid) if self._jobs else "",
            "-": lambda: "himBHs" if self.interactive else "hB",
            "0": lambda: ("-" if self.interactive else "") + ("sh" if self.ash else "bash"),
            "RANDOM": lambda: str(self.random.randint(0, 32767)),
            "UID": lambda: str(self.uid),
            "EUID": lambda: str(self.uid),
            "PPID": lambda: str(self.pid - self.random.randint(1, 5)),
            "SECONDS": lambda: str(int(self.now() - self.started)),
            "BASH": lambda: "" if self.ash else "/usr/bin/bash",
            "BASH_VERSION": lambda: "" if self.ash else "5.0.17(1)-release",
            "HOSTTYPE": lambda: self.profile.definition.kernel.machine,
            "OSTYPE": lambda: "" if self.ash else "linux-gnu",
        }
        if name in special and name not in self.variables:
            return special[name]()
        if name.isdigit():
            return ""
        return self.variables.get(name, "")

    def _tilde(self, text: str) -> str:
        if text == "~" or text.startswith("~/"):
            return self.home + text[1:]
        return text

    def _glob(self, pattern: str) -> list[str]:
        absolute = pattern.startswith("/")
        parts = [part for part in pattern.split("/") if part]
        candidates = ["/" if absolute else ""]
        for part in parts:
            matched: list[str] = []
            for base in candidates:
                directory = posixpath.join(self.cwd, base) if not absolute else base or "/"
                if not _GLOB.search(part):
                    matched.append(posixpath.join(base, part) if base else part)
                    continue
                try:
                    entries = self.fs.listdir(directory or ".", self.cwd)
                except FilesystemError:
                    continue
                for entry in entries:
                    if entry.name.startswith(".") and not part.startswith("."):
                        continue
                    if len(entry.name) <= 255 and fnmatchcase(entry.name, part):
                        matched.append(posixpath.join(base, entry.name) if base else entry.name)
                        if len(matched) >= MAX_GLOB_MATCHES:
                            break
            candidates = matched
            if not candidates:
                break
        existing = [path for path in candidates if self.fs.exists(path, self.cwd)]
        return sorted(existing) if existing else [pattern]

    # Redirections

    def _redirections(
        self, redirections: list[Redirection], depth: int, stderr: bytearray
    ) -> "_Plan | None":
        plan = _Plan()
        for redirection in redirections:
            target = self.expand_single(redirection.target, depth, stderr)
            operator = redirection.operator
            try:
                if operator in (">&", "<&"):
                    if redirection.fd == 2 and target == "1":
                        plan.stderr = plan.stdout
                    elif redirection.fd == 1 and target == "2":
                        plan.stdout = plan.stderr
                    continue
                if operator in ("<<", "<<-", "<<<"):
                    plan.stdin = encode(target + "\n") if operator == "<<<" else b""
                    continue
                if operator == "<":
                    plan.stdin = b"" if self._is_null(target) else self.fs.read(target, self.cwd)
                    continue
                destination = self._open(target, append=operator in (">>", "&>>"))
                if operator in ("&>", "&>>"):
                    plan.stdout = plan.stderr = destination
                elif redirection.fd == 2:
                    plan.stderr = destination
                else:
                    plan.stdout = destination
            except FilesystemError as error:
                self._write(stderr, f"{self.error_prefix()}: {target}: {error.message}\n")
                return None
        return plan

    def _is_null(self, path: str) -> bool:
        return self.fs.absolute(path, self.cwd) in ("/dev/null", "/dev/zero")

    def _open(self, path: str, *, append: bool) -> str:
        """Create or truncate a redirection target and return its absolute path."""
        if self._is_null(path):
            return _NULL
        if path in ("/dev/stdout", "/dev/stderr", "/dev/tty"):
            return path
        absolute = self.fs.absolute(path, self.cwd)
        if self.fs.is_dir(absolute):
            raise FilesystemError("EISDIR", path)
        self.fs.write(absolute, b"", append=append)
        self.tags.update(_file_tags(absolute))
        return absolute

    def _deliver(
        self, plan: "_Plan", out: bytes, err: bytes, stdout: bytearray, stderr: bytearray
    ) -> None:
        for data, destination, default in (
            (out, plan.stdout, stdout),
            (err, plan.stderr, stderr),
        ):
            if not data or destination == _NULL:
                continue
            if destination is None or destination in ("/dev/stdout", "/dev/tty"):
                self._write(default, data)
            elif destination == "/dev/stderr":
                self._write(stderr, data)
            else:
                try:
                    self.fs.write(destination, data, append=True)
                except FilesystemError as error:
                    self._write(stderr, f"{self.error_prefix()}: {error.path}: {error.message}\n")


_NULL = "\0null"


@dataclass
class _Plan:
    stdout: str | None = None
    stderr: str | None = None
    stdin: bytes | None = None


class PromptHandler:
    """A command waiting for the next line, such as ``passwd`` asking for a password."""

    prompt: str = ""
    echo: bool = False
    tags: set[str]

    def __init__(self) -> None:
        self.tags = set()

    def handle(self, shell: Shell, line: str) -> None:
        raise NotImplementedError


def _for_header(and_or: AndOr) -> list[Word] | None:
    """The words of ``for NAME in WORDS`` when it makes up the whole list."""
    if len(and_or.pipelines) != 1 or len(and_or.pipelines[0].commands) != 1:
        return None
    command = and_or.pipelines[0].commands[0]
    words = list(command.words)
    # A nested loop starts after the keyword of the enclosing one: ``do for ...``.
    while words and words[0].literal in ("do", "then", "else", "{"):
        words.pop(0)
    if command.redirections or len(words) < 3 or words[0].literal != "for":
        return None
    if words[2].literal != "in":
        return None
    return words


def _loop_end(lists: list[AndOr], start: int) -> int | None:
    """The index of the list holding the ``done`` that closes the loop at ``start``."""
    nesting = 0
    for index in range(start, len(lists)):
        for word in lists[index].pipelines[0].commands[0].words:
            keyword = word.literal
            if keyword in _LOOP_KEYWORDS:
                nesting += 1
                break
            if keyword == "done":
                nesting -= 1
                if nesting == 0:
                    return index
                continue
            if keyword not in _SKIPPED_KEYWORDS and keyword not in _CLOSING_KEYWORDS:
                break
    return None


def _split_assignment(word: Word) -> tuple[str, Word] | None:
    if not word.segments:
        return None
    first = word.segments[0]
    if not isinstance(first, Literal_) or first.quoted:
        return None
    match = _ASSIGNMENT.match(first.text)
    if match is None:
        return None
    rest = first.text[match.end() :]
    segments = ((Literal_(rest, False),) if rest else ()) + word.segments[1:]
    return match.group(1), Word(segments or (Literal_("", True),))


def _split(value: str, separators: str) -> list[str]:
    if not separators:
        return [value] if value else []
    pattern = "[" + re.escape(separators) + "]+"
    return [part for part in re.split(pattern, value) if part]


def _quote(text: str) -> str:
    if text and re.fullmatch(r"[A-Za-z0-9_./:=@%+,-]+", text):
        return text
    return "'" + text.replace("'", "'\\''") + "'"


_PERSISTENCE_PATHS = (
    "/etc/cron",
    "/var/spool/cron",
    "/etc/rc.local",
    "/etc/init.d/",
    "/etc/systemd/",
    "/lib/systemd/",
    "/etc/profile",
    "/etc/ld.so.preload",
    "authorized_keys",
    ".bashrc",
    ".profile",
    ".bash_profile",
)


def _file_tags(path: str) -> set[str]:
    tags = set()
    if any(marker in path for marker in _PERSISTENCE_PATHS):
        tags.add("command:persistence")
    if path.endswith((".bash_history", "/wtmp", "/btmp", "/lastlog")) or path.startswith(
        "/var/log/"
    ):
        tags.add("command:evasion")
    if path in ("/etc/passwd", "/etc/shadow"):
        tags.add("command:credential-change")
    return tags


def file_tags(path: str) -> set[str]:
    """Tags for a write to ``path``."""
    return _file_tags(path)
