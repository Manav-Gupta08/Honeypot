"""Commands that work with files in the simulated filesystem."""

import base64
import binascii
import hashlib
import posixpath
import stat as stat_module
import time
from fnmatch import fnmatchcase

from honeypot.deception.shell.commands.base import (
    command,
    format_time,
    group_name,
    parse_int,
    read_input,
    split_options,
    user_name,
)
from honeypot.deception.shell.shell import Invocation, file_tags
from honeypot.deception.system.filesystem import FilesystemError, Node

_TERMINAL_WIDTH = 80


def _mode_string(node: Node) -> str:
    kind = {"dir": "d", "link": "l", "char": "c"}.get(node.kind, "-")
    return kind + stat_module.filemode(node.mode)[1:]


def _links(node: Node) -> int:
    if node.is_dir:
        return 2 + sum(1 for child in node.children.values() if child.is_dir)
    return 1


@command("ls")
def ls(invocation: Invocation) -> int:
    options, operands = split_options(invocation.args[1:], long_with_value=("color",))
    long = "l" in options or "n" in options or "g" in options
    show_all = "a" in options
    almost_all = "A" in options
    directory_only = "d" in options
    one_per_line = "1" in options or long or invocation.shell.interactive is False
    reverse = "r" in options
    by_time = "t" in options
    classify = "F" in options
    fs = invocation.fs
    cwd = invocation.cwd
    operands = operands or ["."]
    files: list[tuple[str, Node]] = []
    directories: list[tuple[str, Node]] = []
    status = 0
    for operand in operands:
        try:
            link = fs.lookup(operand, cwd, follow=False)
            node = fs.lookup(operand, cwd)
        except FilesystemError as error:
            shown = operand if invocation.shell.ash else f"cannot access '{operand}'"
            invocation.err(f"ls: {shown}: {error.message}\n")
            status = 2
            continue
        if directory_only or not node.is_dir or (long and link.kind == "link"):
            files.append((operand, link if long else node))
        else:
            directories.append((operand, node))

    def order(entries: list[tuple[str, Node]]) -> list[tuple[str, Node]]:
        if by_time:
            entries = sorted(entries, key=lambda item: -item[1].mtime)
        else:
            entries = sorted(entries, key=lambda item: item[0].lstrip(".").lower())
        return list(reversed(entries)) if reverse else entries

    def render(entries: list[tuple[str, Node]], *, total: bool) -> None:
        if long:
            if total:
                blocks = sum(-(-node.size // 4096) * 4 for _, node in entries)
                invocation.out(f"total {blocks}\n")
            invocation.out(_long_listing(invocation, entries, numeric="n" in options))
            return
        names = [name + (_indicator(node) if classify else "") for name, node in entries]
        if one_per_line:
            invocation.out("".join(name + "\n" for name in names))
        else:
            invocation.out(_columns(names))

    if files:
        render(order(files), total=False)
    for index, (operand, node) in enumerate(directories):
        if len(operands) > 1:
            invocation.out(("\n" if files or index else "") + f"{operand}:\n")
        try:
            children = fs.listdir(operand, cwd)
        except FilesystemError as error:
            invocation.err(f"ls: cannot open directory '{operand}': {error.message}\n")
            status = 2
            continue
        entries = [(child.name, child) for child in children]
        if not (show_all or almost_all):
            entries = [entry for entry in entries if not entry[0].startswith(".")]
        if show_all:
            parent = fs.lookup(posixpath.join(operand, ".."), cwd)
            entries = [(".", node), ("..", parent), *entries]
            ordered = entries[:2] + order(entries[2:])
        else:
            ordered = order(entries)
        render(ordered, total=True)
    return status


def _indicator(node: Node) -> str:
    if node.is_dir:
        return "/"
    if node.kind == "link":
        return "@"
    return "*" if node.executable else ""


def _long_listing(invocation: Invocation, entries: list[tuple[str, Node]], *, numeric: bool) -> str:
    now = invocation.shell.now()
    rows = []
    for name, node in entries:
        owner = str(node.uid) if numeric else user_name(invocation, node.uid)
        group = str(node.gid) if numeric else group_name(invocation, node.gid)
        shown = f"{name} -> {node.target}" if node.kind == "link" else name
        rows.append(
            (
                _mode_string(node),
                str(_links(node)),
                owner,
                group,
                f"{node.device[0]}, {node.device[1]}" if node.device else str(node.size),
                format_time(node.mtime, now=now),
                shown,
            )
        )
    if not rows:
        return ""
    widths = [max(len(row[column]) for row in rows) for column in range(5)]
    lines = []
    for row in rows:
        lines.append(
            f"{row[0]} {row[1]:>{widths[1]}} {row[2]:<{widths[2]}} {row[3]:<{widths[3]}} "
            f"{row[4]:>{widths[4]}} {row[5]} {row[6]}\n"
        )
    return "".join(lines)


def _columns(names: list[str]) -> str:
    if not names:
        return ""
    width = max(len(name) for name in names) + 2
    columns = max(1, _TERMINAL_WIDTH // width)
    rows = -(-len(names) // columns)
    lines = []
    for row in range(rows):
        cells = [names[index] for index in range(row, len(names), rows)]
        lines.append("".join(cell.ljust(width) for cell in cells[:-1]) + cells[-1])
    return "\n".join(lines) + "\n"


@command("cat")
def cat(invocation: Invocation) -> int:
    _, operands = split_options(invocation.args[1:])
    contents, status = _read_each(invocation, operands)
    for data in contents:
        invocation.out(data)
    return status


def _read_each(invocation: Invocation, operands: list[str]) -> tuple[list[bytes], int]:
    if not operands:
        return [invocation.stdin], 0
    contents: list[bytes] = []
    status = 0
    for operand in operands:
        try:
            contents.append(read_input(invocation, operand))
        except FilesystemError as error:
            shown = operand
            if invocation.shell.ash:
                shown = "read error" if error.code == "EISDIR" else f"can't open '{operand}'"
            invocation.err(f"{invocation.name}: {shown}: {error.message}\n")
            status = 1
    return contents, status


@command("more", "less", "zcat")
def pager(invocation: Invocation) -> int:
    return cat(invocation)


@command("touch")
def touch(invocation: Invocation) -> int:
    _, operands = split_options(invocation.args[1:], "dtr")
    if not operands:
        return invocation.fail("missing file operand")
    status = 0
    for operand in operands:
        try:
            invocation.fs.touch(operand, invocation.cwd)
            invocation.tag(*file_tags(invocation.fs.absolute(operand, invocation.cwd)))
        except FilesystemError as error:
            status = invocation.fs_error(error, "cannot touch")
    return status


@command("mkdir")
def mkdir(invocation: Invocation) -> int:
    options, operands = split_options(invocation.args[1:], "m")
    if not operands:
        return invocation.fail("missing operand")
    status = 0
    for operand in operands:
        try:
            invocation.fs.mkdir(operand, invocation.cwd, parents="p" in options)
        except FilesystemError as error:
            status = invocation.fs_error(error, "cannot create directory")
    return status


@command("rm")
def rm(invocation: Invocation) -> int:
    options, operands = split_options(invocation.args[1:])
    recursive = "r" in options or "R" in options or "--recursive" in options
    force = "f" in options or "--force" in options
    if not operands:
        return 0 if force else invocation.fail("missing operand")
    status = 0
    fs = invocation.fs
    for operand in operands:
        absolute = fs.absolute(operand, invocation.cwd)
        if absolute == "/":
            invocation.err("rm: it is dangerous to operate recursively on '/'\n")
            invocation.err("rm: use --no-preserve-root to override this failsafe\n")
            status = 1
            continue
        try:
            node = fs.lookup(operand, invocation.cwd, follow=False)
            if node.is_dir and not recursive:
                invocation.err(f"rm: cannot remove '{operand}': Is a directory\n")
                status = 1
                continue
            if absolute.startswith(("/proc/", "/sys/")):
                raise FilesystemError("EACCES", operand)
            fs.remove(operand, invocation.cwd, recursive=recursive)
        except FilesystemError as error:
            if force and error.code == "ENOENT":
                continue
            invocation.err(f"rm: cannot remove '{operand}': {error.message}\n")
            status = 1
    return status


@command("rmdir")
def rmdir(invocation: Invocation) -> int:
    _, operands = split_options(invocation.args[1:])
    if not operands:
        return invocation.fail("missing operand")
    status = 0
    for operand in operands:
        try:
            invocation.fs.rmdir(operand, invocation.cwd)
        except FilesystemError as error:
            status = invocation.fs_error(error, "failed to remove")
    return status


@command("cp")
def cp(invocation: Invocation) -> int:
    options, operands = split_options(invocation.args[1:], "t")
    if len(operands) < 2:
        return invocation.fail(
            f"missing destination file operand after '{operands[0]}'"
            if operands
            else "missing file operand"
        )
    *sources, destination = operands
    fs = invocation.fs
    status = 0
    for source in sources:
        try:
            node = fs.lookup(source, invocation.cwd)
            if node.is_dir:
                if not ("r" in options or "R" in options or "a" in options):
                    invocation.err(f"cp: -r not specified; omitting directory '{source}'\n")
                    status = 1
                    continue
                _copy_tree(invocation, source, destination)
            else:
                fs.copy(source, destination, invocation.cwd)
            invocation.tag(*file_tags(fs.absolute(destination, invocation.cwd)))
        except FilesystemError as error:
            invocation.err(f"cp: cannot stat '{error.path}': {error.message}\n")
            status = 1
    return status


def _copy_tree(invocation: Invocation, source: str, destination: str) -> None:
    fs = invocation.fs
    cwd = invocation.cwd
    base = fs.realpath(source, cwd)
    target = fs.absolute(destination, cwd)
    if fs.is_dir(target):
        target = posixpath.join(target, posixpath.basename(base))
    if target == base or target.startswith(base.rstrip("/") + "/"):
        raise FilesystemError("EINVAL", destination)
    for path, node in list(fs.walk(base)):
        relative = posixpath.relpath(path, base)
        destination_path = target if relative == "." else posixpath.join(target, relative)
        if node.is_dir:
            fs.mkdir(destination_path, parents=True)
        elif node.kind == "link":
            if not fs.exists(destination_path):
                fs.symlink(node.target, destination_path)
        else:
            fs.write(destination_path, node.data, mode=node.mode)


@command("mv")
def mv(invocation: Invocation) -> int:
    _, operands = split_options(invocation.args[1:], "t")
    if len(operands) < 2:
        return invocation.fail("missing file operand")
    *sources, destination = operands
    status = 0
    for source in sources:
        try:
            invocation.fs.rename(source, destination, invocation.cwd)
            invocation.tag(*file_tags(invocation.fs.absolute(destination, invocation.cwd)))
        except FilesystemError as error:
            invocation.err(f"mv: cannot move '{source}' to '{destination}': {error.message}\n")
            status = 1
    return status


@command("ln")
def ln(invocation: Invocation) -> int:
    options, operands = split_options(invocation.args[1:])
    if len(operands) < 2:
        return invocation.fail("missing file operand")
    target, link = operands[0], operands[-1]
    fs = invocation.fs
    if fs.is_dir(link, invocation.cwd):
        link = posixpath.join(link, posixpath.basename(target.rstrip("/")) or "link")
    try:
        if ("f" in options) and fs.exists(link, invocation.cwd):
            fs.remove(link, invocation.cwd)
        if "s" in options:
            fs.symlink(target, link, invocation.cwd)
        else:
            fs.copy(target, link, invocation.cwd)
    except FilesystemError as error:
        return invocation.fail(f"failed to create link '{link}': {error.message}")
    return 0


def _parse_mode(text: str, current: int) -> int | None:
    if text.isdigit():
        try:
            return int(text, 8)
        except ValueError:
            return None
    mode = current
    for clause in text.split(","):
        who = ""
        index = 0
        while index < len(clause) and clause[index] in "ugoa":
            who += clause[index]
            index += 1
        if index >= len(clause) or clause[index] not in "+-=":
            return None
        operator = clause[index]
        permissions = clause[index + 1 :]
        if any(char not in "rwxXst" for char in permissions):
            return None
        who = who or "a"
        bits = 0
        for scope, shift in (("u", 6), ("g", 3), ("o", 0)):
            if scope in who or "a" in who:
                for char, value in (("r", 4), ("w", 2), ("x", 1), ("X", 1)):
                    if char in permissions:
                        bits |= value << shift
        if "s" in permissions:
            bits |= (0o4000 if "u" in who or "a" in who else 0) | (
                0o2000 if "g" in who or "a" in who else 0
            )
        if "t" in permissions:
            bits |= 0o1000
        if operator == "+":
            mode |= bits
        elif operator == "-":
            mode &= ~bits
        else:
            mask = 0
            for scope, shift in (("u", 6), ("g", 3), ("o", 0)):
                if scope in who or "a" in who:
                    mask |= 0o7 << shift
            mode = (mode & ~mask) | bits
    return mode


@command("chmod")
def chmod(invocation: Invocation) -> int:
    args = [arg for arg in invocation.args[1:] if arg not in ("-R", "-v", "-f", "--recursive")]
    if len(args) < 2:
        return invocation.fail("missing operand")
    mode_text, operands = args[0], args[1:]
    status = 0
    for operand in operands:
        try:
            node = invocation.fs.lookup(operand, invocation.cwd)
            mode = _parse_mode(mode_text, node.mode)
            if mode is None:
                return invocation.fail(f"invalid mode: '{mode_text}'")
            invocation.fs.chmod(operand, mode, invocation.cwd)
        except FilesystemError as error:
            invocation.err(f"chmod: cannot access '{operand}': {error.message}\n")
            status = 1
    return status


@command("chown", "chgrp")
def chown(invocation: Invocation) -> int:
    args = [arg for arg in invocation.args[1:] if not arg.startswith("-")]
    if len(args) < 2:
        return invocation.fail("missing operand")
    owner, operands = args[0], args[1:]
    shell = invocation.shell
    status = 0
    for operand in operands:
        try:
            node = invocation.fs.lookup(operand, invocation.cwd)
        except FilesystemError as error:
            invocation.err(f"{invocation.name}: cannot access '{operand}': {error.message}\n")
            status = 1
            continue
        if not shell.is_root:
            invocation.err(
                f"{invocation.name}: changing ownership of '{operand}': Operation not permitted\n"
            )
            status = 1
            continue
        user, _, group = owner.partition(":")
        if invocation.name == "chgrp":
            user, group = "", owner
        account = shell.profile.account(user) if user else None
        if user and account is None and parse_int(user) is None:
            return invocation.fail(f"invalid user: '{owner}'")
        if account is not None:
            node.uid = account.uid
        elif user:
            node.uid = parse_int(user) or 0
        if group:
            gid = next((g.gid for g in shell.profile.definition.groups if g.name == group), None)
            if gid is None and parse_int(group) is None:
                return invocation.fail(f"invalid group: '{owner}'")
            node.gid = gid if gid is not None else (parse_int(group) or 0)
    return status


@command("stat")
def stat(invocation: Invocation) -> int:
    _, operands = split_options(invocation.args[1:], "cf")
    if not operands:
        return invocation.fail("missing operand")
    status = 0
    for operand in operands:
        try:
            node = invocation.fs.lookup(operand, invocation.cwd, follow=False)
        except FilesystemError as error:
            invocation.err(f"stat: cannot statx '{operand}': {error.message}\n")
            status = 1
            continue
        kind = {
            "dir": "directory",
            "link": "symbolic link",
            "char": "character special file",
        }.get(node.kind, "regular file" if node.size else "regular empty file")
        stamp = time.strftime("%Y-%m-%d %H:%M:%S.000000000 +0000", time.gmtime(node.mtime))
        name = f"{operand} -> {node.target}" if node.kind == "link" else operand
        invocation.out(
            f"  File: {name}\n"
            f"  Size: {node.size:<15} Blocks: {-(-node.size // 512):<10} IO Block: 4096   {kind}\n"
            f"Device: ca01h/51713d\tInode: {abs(hash(id(node))) % 900_000 + 100_000:<11} "
            f"Links: {_links(node)}\n"
            f"Access: ({node.mode & 0o7777:04o}/{_mode_string(node)})  "
            f"Uid: ({node.uid:5d}/{user_name(invocation, node.uid):>8})   "
            f"Gid: ({node.gid:5d}/{group_name(invocation, node.gid):>8})\n"
            f"Access: {stamp}\nModify: {stamp}\nChange: {stamp}\n Birth: -\n"
        )
    return status


@command("find")
def find(invocation: Invocation) -> int:
    args = invocation.args[1:]
    roots: list[str] = []
    while args and not args[0].startswith(("-", "(", "!")):
        roots.append(args.pop(0))
    roots = roots or ["."]
    name_pattern: str | None = None
    kind: str | None = None
    insensitive = False
    max_depth: int | None = None
    index = 0
    while index < len(args):
        arg = args[index]
        value = args[index + 1] if index + 1 < len(args) else ""
        if arg in ("-name", "-iname"):
            name_pattern, insensitive = value, arg == "-iname"
            index += 2
        elif arg == "-type":
            kind = value
            index += 2
        elif arg == "-maxdepth":
            max_depth = parse_int(value)
            index += 2
        elif arg in ("-perm", "-user", "-group", "-size", "-mtime", "-newer", "-exec"):
            if arg == "-exec":
                break
            index += 2
        else:
            index += 1
    fs = invocation.fs
    status = 0
    count = 0
    for root in roots:
        try:
            base = fs.realpath(root, invocation.cwd)
            walk = list(fs.walk(root, invocation.cwd))
        except FilesystemError as error:
            invocation.err(f"find: '{root}': {error.message}\n")
            status = 1
            continue
        for path, node in walk:
            relative = posixpath.relpath(path, base)
            depth = 0 if relative == "." else relative.count("/") + 1
            if max_depth is not None and depth > max_depth:
                continue
            shown = root if relative == "." else posixpath.join(root, relative)
            if kind == "f" and not node.is_file:
                continue
            if kind == "d" and not node.is_dir:
                continue
            if kind == "l" and node.kind != "link":
                continue
            if kind == "c" and node.kind != "char":
                continue
            if name_pattern is not None and not _name_matches(
                posixpath.basename(shown), name_pattern, insensitive
            ):
                continue
            invocation.out(shown + "\n")
            count += 1
            if count >= 10_000:
                return status
    return status


def _name_matches(name: str, pattern: str, insensitive: bool) -> bool:
    if len(name) > 255 or len(pattern) > 255:
        return False
    if insensitive:
        return fnmatchcase(name.lower(), pattern.lower())
    return fnmatchcase(name, pattern)


@command("readlink", "realpath")
def readlink(invocation: Invocation) -> int:
    options, operands = split_options(invocation.args[1:])
    status = 0
    for operand in operands:
        try:
            if invocation.name == "realpath" or "f" in options or "e" in options:
                invocation.out(invocation.fs.realpath(operand, invocation.cwd) + "\n")
            else:
                node = invocation.fs.lookup(operand, invocation.cwd, follow=False)
                if node.kind != "link":
                    status = 1
                    continue
                invocation.out(node.target + "\n")
        except FilesystemError as error:
            if invocation.name == "realpath":
                invocation.err(f"realpath: {operand}: {error.message}\n")
            status = 1
    return status


@command("basename")
def basename(invocation: Invocation) -> int:
    args = invocation.args[1:]
    if not args:
        return invocation.fail("missing operand")
    name = posixpath.basename(args[0].rstrip("/")) or "/"
    if len(args) > 1 and name.endswith(args[1]) and name != args[1]:
        name = name[: -len(args[1])]
    invocation.out(name + "\n")
    return 0


@command("dirname")
def dirname(invocation: Invocation) -> int:
    args = invocation.args[1:]
    if not args:
        return invocation.fail("missing operand")
    for arg in args:
        invocation.out((posixpath.dirname(arg.rstrip("/")) or ".") + "\n")
    return 0


@command("mktemp")
def mktemp(invocation: Invocation) -> int:
    options, operands = split_options(invocation.args[1:], "p")
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    suffix = "".join(invocation.shell.random.choice(alphabet) for _ in range(10))
    template = operands[0] if operands else "tmp.XXXXXXXXXX"
    count = len(template) - len(template.rstrip("X"))
    name = template[: len(template) - count] + suffix[:count] if count >= 3 else template
    path = name if name.startswith("/") else posixpath.join(options.get("p", "/tmp"), name)
    try:
        if "d" in options:
            invocation.fs.mkdir(path)
        else:
            invocation.fs.write(path, b"", mode=0o600)
    except FilesystemError as error:
        return invocation.fail(f"failed to create file via template '{template}': {error.message}")
    invocation.out(path + "\n")
    return 0


@command("dd")
def dd(invocation: Invocation) -> int:
    settings = dict(arg.partition("=")[::2] for arg in invocation.args[1:] if "=" in arg)
    block = _size(settings.get("bs", "512")) or 512
    count = parse_int(settings.get("count", "")) if "count" in settings else None
    skip = parse_int(settings.get("skip", "0")) or 0
    source = settings.get("if")
    try:
        wanted = None if count is None else (skip + max(count, 0)) * block
        data = read_input(invocation, source, size=wanted) if source else invocation.stdin
    except FilesystemError as error:
        return invocation.fail(f"failed to open '{source}': {error.message}")
    data = data[skip * block :]
    if count is not None:
        data = data[: max(count, 0) * block]
    output = settings.get("of")
    if output and output.startswith("/dev/"):
        invocation.tag("command:destruction")
        output = None if output == "/dev/null" else output
        if output is not None:
            return invocation.fail(f"failed to open '{output}': Permission denied")
    if output:
        try:
            invocation.fs.write(output, data, invocation.cwd)
        except FilesystemError as error:
            return invocation.fail(f"failed to open '{output}': {error.message}")
    else:
        invocation.out(data)
    blocks = -(-len(data) // block) if block else 0
    full, partial = divmod(len(data), block)
    invocation.err(
        f"{full}+{1 if partial else 0} records in\n{full}+{1 if partial else 0} records out\n"
        f"{len(data)} bytes copied, 0.000{blocks % 9 + 1}2 s, {len(data) or 0} kB/s\n"
    )
    return 0


def _size(text: str) -> int | None:
    units = {"k": 1024, "K": 1024, "M": 1024**2, "G": 1024**3, "c": 1, "w": 2, "b": 512}
    if text and text[-1] in units:
        number = parse_int(text[:-1])
        return None if number is None else min(number * units[text[-1]], 1 << 24)
    number = parse_int(text)
    return None if number is None else min(number, 1 << 24)


@command("tee")
def tee(invocation: Invocation) -> int:
    options, operands = split_options(invocation.args[1:])
    data = invocation.stdin
    status = 0
    for operand in operands:
        try:
            invocation.fs.write(operand, data, invocation.cwd, append="a" in options)
            invocation.tag(*file_tags(invocation.fs.absolute(operand, invocation.cwd)))
        except FilesystemError as error:
            invocation.err(f"tee: {operand}: {error.message}\n")
            status = 1
    invocation.out(data)
    return status


@command("md5sum", "sha1sum", "sha256sum", "sha512sum")
def checksum(invocation: Invocation) -> int:
    algorithm = invocation.name.removesuffix("sum")
    _, operands = split_options(invocation.args[1:])
    status = 0
    for name in operands or ["-"]:
        try:
            data = read_input(invocation, name)
        except FilesystemError as error:
            invocation.err(f"{invocation.name}: {name}: {error.message}\n")
            status = 1
            continue
        invocation.out(f"{hashlib.new(algorithm, data).hexdigest()}  {name}\n")
    return status


@command("base64")
def base64_(invocation: Invocation) -> int:
    options, operands = split_options(invocation.args[1:], "w")
    try:
        data = read_input(invocation, operands[0]) if operands else invocation.stdin
    except FilesystemError as error:
        return invocation.fail(f"{operands[0]}: {error.message}")
    if "d" in options or "--decode" in options:
        try:
            cleaned = b"".join(data.split())
            invocation.out(base64.b64decode(cleaned + b"=" * (-len(cleaned) % 4)))
        except (binascii.Error, ValueError):
            return invocation.fail("invalid input")
        return 0
    encoded = base64.b64encode(data).decode()
    wrap = parse_int(options.get("w", "76"))
    if wrap:
        encoded = "\n".join(encoded[i : i + wrap] for i in range(0, len(encoded), wrap))
    invocation.out(encoded + "\n" if encoded else "")
    return 0


@command("chattr", "lsattr")
def chattr(invocation: Invocation) -> int:
    operands = [arg for arg in invocation.args[1:] if not arg.startswith(("+", "-"))]
    for operand in operands:
        if not invocation.fs.exists(operand, invocation.cwd):
            invocation.err(
                f"{invocation.name}: No such file or directory while trying to stat {operand}\n"
            )
            return 1
        if invocation.name == "lsattr":
            invocation.out(f"--------------e----- {operand}\n")
    return 0


@command("du")
def du(invocation: Invocation) -> int:
    options, operands = split_options(invocation.args[1:], "d")
    status = 0
    for operand in operands or ["."]:
        try:
            total = sum(node.size for _, node in invocation.fs.walk(operand, invocation.cwd))
        except FilesystemError as error:
            invocation.err(f"du: cannot access '{operand}': {error.message}\n")
            status = 1
            continue
        kilobytes = max(4, -(-total // 1024))
        size = (
            f"{kilobytes / 1024:.1f}M"
            if "h" in options and kilobytes >= 1024
            else (f"{kilobytes}K" if "h" in options else str(kilobytes))
        )
        invocation.out(f"{size}\t{operand}\n")
    return status
