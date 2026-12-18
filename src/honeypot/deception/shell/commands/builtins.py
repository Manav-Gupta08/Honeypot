"""Shell builtins: commands bash runs itself, without a program on the PATH."""

import re

from honeypot.deception.shell.commands.base import command, parse_int, split_options
from honeypot.deception.shell.parser import decode_escapes
from honeypot.deception.shell.shell import ExitShell, Invocation
from honeypot.deception.system.filesystem import FilesystemError

_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_FORMAT = re.compile(r"%([-+ 0#]*)(\d*)(?:\.(\d*))?([sdibxXoceufg%])")
_MAX_WIDTH = 1024

BUILTIN_NAMES = (
    ".",
    ":",
    "[",
    "alias",
    "bg",
    "builtin",
    "cd",
    "command",
    "echo",
    "eval",
    "exec",
    "exit",
    "export",
    "false",
    "fg",
    "hash",
    "history",
    "jobs",
    "kill",
    "logout",
    "printf",
    "pwd",
    "read",
    "set",
    "shopt",
    "source",
    "test",
    "trap",
    "true",
    "type",
    "ulimit",
    "umask",
    "unalias",
    "unset",
    "wait",
)


@command("cd", builtin=True)
def cd(invocation: Invocation) -> int:
    shell = invocation.shell
    operands = [arg for arg in invocation.args[1:] if arg not in ("-L", "-P", "--")]
    target = operands[0] if operands else shell.home
    if len(operands) > 1:
        invocation.err(f"{shell.error_prefix()}: cd: too many arguments\n")
        return 1
    if target == "-":
        target = shell.variables.get("OLDPWD", shell.cwd)
        invocation.out(target + "\n")
    try:
        node = shell.fs.lookup(target, shell.cwd)
        if not node.is_dir:
            raise FilesystemError("ENOTDIR", target)
        if not shell.fs._may(node, 0o1):
            raise FilesystemError("EACCES", target)
    except FilesystemError as error:
        shown = f"line 0: can't cd to {target}" if shell.ash else target
        invocation.err(f"{shell.error_prefix()}: cd: {shown}: {error.message}\n")
        return 1
    shell.variables["OLDPWD"] = shell.cwd
    shell.cwd = shell.fs.absolute(target, shell.cwd)
    shell.variables["PWD"] = shell.cwd
    return 0


@command("pwd", builtin=True)
def pwd(invocation: Invocation) -> int:
    invocation.out(invocation.shell.cwd + "\n")
    return 0


@command("echo", builtin=True)
def echo(invocation: Invocation) -> int:
    args = invocation.args[1:]
    newline = True
    escapes = False
    while args and re.fullmatch(r"-[neE]+", args[0]):
        for letter in args[0][1:]:
            if letter == "n":
                newline = False
            elif letter == "e":
                escapes = True
            else:
                escapes = False
        args = args[1:]
    text = " ".join(args)
    if escapes:
        stop = _has_stop(text)
        text = decode_escapes(text, octal_prefix=True)
        if stop:
            newline = False
    invocation.out(text + ("\n" if newline else ""))
    return 0


def _has_stop(text: str) -> bool:
    position = text.find("\\c")
    while position > 0 and text[position - 1] == "\\":
        position = text.find("\\c", position + 2)
    return position >= 0


@command("printf", builtin=True)
def printf(invocation: Invocation) -> int:
    args = invocation.args[1:]
    if args[:1] == ["--"]:
        args = args[1:]
    if not args:
        invocation.err("printf: usage: printf [-v var] format [arguments]\n")
        return 2
    if args[0] == "-v" and len(args) >= 3:
        name, args = args[1], args[2:]
        output = _printf(invocation, args[0], args[1:])
        if _NAME.match(name):
            invocation.shell.variables[name] = output
        return 0
    invocation.out(_printf(invocation, args[0], args[1:]))
    return 0


def _printf(invocation: Invocation, template: str, values: list[str]) -> str:
    template = decode_escapes(template, octal_prefix=False)
    result: list[str] = []
    remaining = list(values)
    for _ in range(64):
        used = False
        position = 0
        for match in _FORMAT.finditer(template):
            result.append(template[position : match.start()])
            position = match.end()
            flags, width, precision, kind = match.groups()
            if kind == "%":
                result.append("%")
                continue
            used = True
            value = remaining.pop(0) if remaining else ""
            result.append(_format_one(invocation, flags, width, precision, kind, value))
        result.append(template[position:])
        if not used or not remaining:
            break
    return "".join(result)


def _format_one(
    invocation: Invocation, flags: str, width: str, precision: str | None, kind: str, value: str
) -> str:
    size = str(min(int(width), _MAX_WIDTH)) if width else ""
    digits = "." + str(min(int(precision or "0"), _MAX_WIDTH)) if precision is not None else ""
    align = "<" if "-" in flags else ">"
    if kind in "sb":
        text = decode_escapes(value, octal_prefix=True) if kind == "b" else value
        return format(text, align + size + digits)
    if kind == "c":
        return format(value[:1], align + size)
    sign = "+" if "+" in flags else (" " if " " in flags else "")
    zero = "0" if "0" in flags and "-" not in flags else ""
    prefix = ("<" if "-" in flags else "") + sign + zero + size
    if kind in "feg":
        try:
            number = float(value or "0")
        except ValueError:
            invocation.err(f"{invocation.shell.error_prefix()}: printf: {value}: invalid number\n")
            number = 0.0
        return format(number, prefix + (digits or ".6") + kind)
    parsed = _integer(value)
    if parsed is None:
        invocation.err(f"{invocation.shell.error_prefix()}: printf: {value}: invalid number\n")
        parsed = 0
    code = {"d": "d", "i": "d", "u": "d", "x": "x", "X": "X", "o": "o"}[kind]
    return format(parsed, prefix + code)


def _integer(value: str) -> int | None:
    value = value.strip()
    if not value:
        return 0
    if len(value) > 1 and value[0] in "'\"":
        return ord(value[1])
    try:
        return int(value, 0) if value.lower().startswith(("0x", "0o")) else int(value)
    except ValueError:
        return None


@command("export", builtin=True)
def export(invocation: Invocation) -> int:
    shell = invocation.shell
    options, operands = split_options(invocation.args[1:])
    if not operands:
        for name in sorted(shell.exported):
            value = shell.variables.get(name, "").replace('"', '\\"')
            invocation.out(f'declare -x {name}="{value}"\n')
        return 0
    status = 0
    for operand in operands:
        name, has_value, value = operand.partition("=")
        if not _NAME.match(name):
            invocation.err(f"{shell.error_prefix()}: export: `{operand}': not a valid identifier\n")
            status = 1
            continue
        if has_value:
            shell.variables[name] = value
        if "n" in options:
            shell.exported.discard(name)
        else:
            shell.exported.add(name)
    return status


@command("unset", builtin=True)
def unset(invocation: Invocation) -> int:
    shell = invocation.shell
    _, operands = split_options(invocation.args[1:])
    for name in operands:
        shell.variables.pop(name, None)
        shell.exported.discard(name)
    return 0


@command("alias", builtin=True)
def alias(invocation: Invocation) -> int:
    shell = invocation.shell
    operands = invocation.args[1:]
    if not operands:
        for name in sorted(shell.aliases):
            invocation.out(f"alias {name}='{shell.aliases[name]}'\n")
        return 0
    status = 0
    for operand in operands:
        name, has_value, value = operand.partition("=")
        if has_value and _NAME.match(name.replace("-", "_")):
            shell.aliases[name] = value
            if len(shell.aliases) > 100:
                shell.aliases.pop(next(iter(shell.aliases)))
        elif name in shell.aliases:
            invocation.out(f"alias {name}='{shell.aliases[name]}'\n")
        else:
            invocation.err(f"{shell.error_prefix()}: alias: {name}: not found\n")
            status = 1
    return status


@command("unalias", builtin=True)
def unalias(invocation: Invocation) -> int:
    shell = invocation.shell
    for name in invocation.args[1:]:
        if name == "-a":
            shell.aliases.clear()
        else:
            shell.aliases.pop(name, None)
    return 0


@command("history", builtin=True)
def history(invocation: Invocation) -> int:
    shell = invocation.shell
    options, operands = split_options(invocation.args[1:], "d")
    if "c" in options:
        shell.history.clear()
        return 0
    entries = shell.history
    if operands and (count := parse_int(operands[0])) is not None:
        entries = entries[-count:] if count > 0 else []
    start = len(shell.history) - len(entries) + 1
    for number, line in enumerate(entries, start):
        invocation.out(f"{number:5d}  {line}\n")
    return 0


@command("exit", "logout", builtin=True)
def exit_(invocation: Invocation) -> int:
    args = invocation.args[1:]
    status = parse_int(args[0]) if args else invocation.shell.status
    if invocation.depth == 0 and invocation.shell.interactive:
        invocation.err("logout\n")
    raise ExitShell((status if status is not None else 2) & 0xFF)


@command("true", ":", builtin=True)
def true(invocation: Invocation) -> int:
    return 0


@command("false", builtin=True)
def false(invocation: Invocation) -> int:
    return 1


@command("type", builtin=True)
def type_(invocation: Invocation) -> int:
    shell = invocation.shell
    status = 0
    for name in [arg for arg in invocation.args[1:] if not arg.startswith("-")]:
        if name in shell.aliases:
            invocation.out(f"{name} is aliased to `{shell.aliases[name]}'\n")
        elif name in BUILTIN_NAMES:
            invocation.out(f"{name} is a shell builtin\n")
        elif (path := shell.which(name)) is not None:
            invocation.out(f"{name} is {path}\n")
        else:
            invocation.err(f"{shell.error_prefix()}: type: {name}: not found\n")
            status = 1
    return status


@command("source", ".", builtin=True)
def source(invocation: Invocation) -> int:
    shell = invocation.shell
    if len(invocation.args) < 2:
        invocation.err(f"{shell.error_prefix()}: {invocation.name}: filename argument required\n")
        return 2
    path = invocation.args[1]
    try:
        text = shell.fs.read(path, shell.cwd)
    except FilesystemError as error:
        invocation.err(f"{shell.error_prefix()}: {path}: {error.message}\n")
        return 1
    return shell.run_script(text.decode("utf-8", "surrogateescape"), invocation, path)


@command("eval", builtin=True)
def eval_(invocation: Invocation) -> int:
    from honeypot.deception.shell.shell import MAX_DEPTH

    if invocation.depth >= MAX_DEPTH:
        return 0
    source_text = " ".join(invocation.args[1:])
    return invocation.shell.run(
        source_text,
        stdout=invocation.stdout,
        stderr=invocation.stderr,
        stdin=invocation.stdin,
        depth=invocation.depth + 1,
    )


@command("exec", "command", "builtin", builtin=True)
def exec_(invocation: Invocation) -> int:
    args = list(invocation.args[1:])
    if invocation.name == "command" and args[:1] == ["-v"]:
        shell = invocation.shell
        status = 1
        for name in args[1:]:
            if name in BUILTIN_NAMES:
                invocation.out(name + "\n")
                status = 0
            elif (path := shell.which(name)) is not None:
                invocation.out(path + "\n")
                status = 0
        return status
    while args and args[0].startswith("-"):
        args = args[1:]
    if not args:
        return 0
    invocation.args = args
    return invocation.shell.dispatch(invocation)


@command("read", builtin=True)
def read(invocation: Invocation) -> int:
    shell = invocation.shell
    options, names = split_options(invocation.args[1:], "pdtnNu")
    if "p" in options:
        invocation.err(options["p"])
    data = invocation.stdin.decode("utf-8", "surrogateescape")
    if not data:
        return 1
    line = data.split("\n", 1)[0]
    names = names or ["REPLY"]
    fields = line.split(None, len(names) - 1) if len(names) > 1 else [line]
    for index, name in enumerate(names):
        if _NAME.match(name):
            shell.variables[name] = fields[index] if index < len(fields) else ""
    return 0


@command("ulimit", builtin=True)
def ulimit(invocation: Invocation) -> int:
    args = invocation.args[1:]
    if "-a" in args:
        invocation.out(
            "core file size          (blocks, -c) 0\n"
            "data seg size           (kbytes, -d) unlimited\n"
            "file size               (blocks, -f) unlimited\n"
            "max user processes              (-u) 15392\n"
            "open files                      (-n) 1024\n"
            "stack size              (kbytes, -s) 8192\n"
        )
    elif "-n" in args and len(args) == 1:
        invocation.out("1024\n")
    elif len(args) <= 1:
        invocation.out("unlimited\n")
    return 0


@command("umask", builtin=True)
def umask(invocation: Invocation) -> int:
    if len(invocation.args) == 1:
        invocation.out("0022\n")
    return 0


@command("wait", "hash", "shopt", "trap", "set", "jobs", "bg", "fg", builtin=True)
def ignored(invocation: Invocation) -> int:
    if invocation.name in ("fg", "bg") and len(invocation.args) == 1:
        prefix = invocation.shell.error_prefix()
        invocation.err(f"{prefix}: {invocation.name}: current: no such job\n")
        return 1
    return 0


@command("kill", builtin=True)
def kill(invocation: Invocation) -> int:
    shell = invocation.shell
    args = invocation.args[1:]
    if not args or args == ["-l"]:
        if args == ["-l"]:
            invocation.out(
                " 1) SIGHUP\t 2) SIGINT\t 3) SIGQUIT\t 4) SIGILL\t 5) SIGTRAP\n"
                " 6) SIGABRT\t 7) SIGBUS\t 8) SIGFPE\t 9) SIGKILL\t10) SIGUSR1\n"
                "11) SIGSEGV\t12) SIGUSR2\t13) SIGPIPE\t14) SIGALRM\t15) SIGTERM\n"
            )
            return 0
        invocation.err(
            "kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or "
            "kill -l [sigspec]\n"
        )
        return 2
    known = {process.pid for process in shell.profile.processes} | {shell.pid}
    status = 0
    for arg in args:
        if arg.startswith("-"):
            continue
        pid = parse_int(arg)
        if pid is None:
            invocation.err(
                f"{shell.error_prefix()}: kill: {arg}: arguments must be process or job IDs\n"
            )
            status = 1
        elif pid not in known:
            invocation.err(f"{shell.error_prefix()}: kill: ({pid}) - No such process\n")
            status = 1
        elif not shell.is_root:
            invocation.err(f"{shell.error_prefix()}: kill: ({pid}) - Operation not permitted\n")
            status = 1
    return status


@command("test", "[", builtin=True)
def test(invocation: Invocation) -> int:
    args = invocation.args[1:]
    if invocation.name == "[":
        if not args or args[-1] != "]":
            invocation.err(f"{invocation.shell.error_prefix()}: [: missing `]'\n")
            return 2
        args = args[:-1]
    negate = False
    while args and args[0] == "!":
        negate = not negate
        args = args[1:]
    result = _evaluate(invocation, args)
    if result is None:
        return 2
    return 0 if result != negate else 1


def _evaluate(invocation: Invocation, args: list[str]) -> bool | None:
    fs = invocation.fs
    cwd = invocation.cwd
    if not args:
        return False
    if len(args) == 1:
        return args[0] != ""
    if len(args) == 2:
        operator, operand = args
        if operator == "-n":
            return operand != ""
        if operator == "-z":
            return operand == ""
        try:
            node = fs.lookup(operand, cwd, follow=operator != "-L")
        except FilesystemError:
            return False
        checks = {
            "-e": True,
            "-a": True,
            "-f": node.is_file,
            "-d": node.is_dir,
            "-L": node.kind == "link",
            "-h": node.kind == "link",
            "-s": node.size > 0,
            "-r": fs._may(node, 0o4),
            "-w": fs._may(node, 0o2),
            "-x": fs._may(node, 0o1) and (node.executable or node.is_dir),
        }
        return checks.get(operator, False)
    if len(args) == 3:
        left, operator, right = args
        if operator in ("=", "=="):
            return left == right
        if operator == "!=":
            return left != right
        numbers = {"-eq", "-ne", "-lt", "-le", "-gt", "-ge"}
        if operator in numbers:
            a, b = parse_int(left), parse_int(right)
            if a is None or b is None:
                bad = left if a is None else right
                invocation.err(
                    f"{invocation.shell.error_prefix()}: test: {bad}: integer expression expected\n"
                )
                return None
            return {
                "-eq": a == b,
                "-ne": a != b,
                "-lt": a < b,
                "-le": a <= b,
                "-gt": a > b,
                "-ge": a >= b,
            }[operator]
    return False
