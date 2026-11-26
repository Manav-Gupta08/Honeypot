"""Text processing commands.

Patterns from the attacker are never compiled as regular expressions: ``grep``,
``sed`` and ``awk`` match literal text only, so no input can trigger catastrophic
backtracking.
"""

from honeypot.deception.shell.commands.base import (
    command,
    parse_int,
    read_input,
    split_options,
)
from honeypot.deception.shell.shell import MAX_DEPTH, Invocation, decode, encode
from honeypot.deception.system.filesystem import FilesystemError

_MAX_GENERATED_LINES = 100_000


def _lines(data: bytes) -> list[bytes]:
    lines = data.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    return lines


def _join(lines: list[bytes]) -> bytes:
    return b"".join(line + b"\n" for line in lines)


def _inputs(invocation: Invocation, operands: list[str]) -> tuple[list[tuple[str, bytes]], int]:
    if not operands:
        return [("-", invocation.stdin)], 0
    result: list[tuple[str, bytes]] = []
    status = 0
    for operand in operands:
        try:
            result.append((operand, read_input(invocation, operand)))
        except FilesystemError as error:
            message = (
                f"cannot open '{operand}' for reading: {error.message}"
                if invocation.name in ("head", "tail")
                else f"{operand}: {error.message}"
            )
            invocation.err(f"{invocation.name}: {message}\n")
            status = 1
    return result, status


def _count_option(args: list[str]) -> tuple[int | None, list[str], bool]:
    """Extract ``-n N``, ``-N`` or ``-c N`` style counts used by head and tail."""
    count: int | None = None
    rest: list[str] = []
    by_bytes = False
    index = 0
    while index < len(args):
        arg = args[index]
        if arg in ("-n", "-c") and index + 1 < len(args):
            count = parse_int(args[index + 1].lstrip("+-"))
            by_bytes = arg == "-c"
            index += 2
            continue
        if arg.startswith(("-n", "-c")) and len(arg) > 2:
            count = parse_int(arg[2:].lstrip("+-"))
            by_bytes = arg.startswith("-c")
        elif arg.startswith("-") and arg[1:].isdigit():
            count = int(arg[1:])
        elif not arg.startswith("-") or arg == "-":
            rest.append(arg)
        index += 1
    return count, rest, by_bytes


@command("head")
def head(invocation: Invocation) -> int:
    count, operands, by_bytes = _count_option(invocation.args[1:])
    count = 10 if count is None else count
    inputs, status = _inputs(invocation, operands)
    for index, (name, data) in enumerate(inputs):
        if len(inputs) > 1:
            invocation.out(("\n" if index else "") + f"==> {name} <==\n")
        invocation.out(data[:count] if by_bytes else _join(_lines(data)[:count]))
    return status


@command("tail")
def tail(invocation: Invocation) -> int:
    count, operands, by_bytes = _count_option(invocation.args[1:])
    count = 10 if count is None else count
    inputs, status = _inputs(invocation, operands)
    for index, (name, data) in enumerate(inputs):
        if len(inputs) > 1:
            invocation.out(("\n" if index else "") + f"==> {name} <==\n")
        if by_bytes:
            invocation.out(data[-count:] if count else b"")
        else:
            lines = _lines(data)
            invocation.out(_join(lines[-count:] if count else []))
    return status


@command("wc")
def wc(invocation: Invocation) -> int:
    options, operands = split_options(invocation.args[1:])
    selected = [letter for letter in "lwc" if letter in options] or ["l", "w", "c"]
    if "m" in options:
        selected = [*selected, "c"] if "c" not in selected else selected
    inputs, status = _inputs(invocation, operands)
    totals = {"l": 0, "w": 0, "c": 0}
    rows = []
    for name, data in inputs:
        counts = {"l": data.count(b"\n"), "w": len(data.split()), "c": len(data)}
        for key in totals:
            totals[key] += counts[key]
        rows.append(([counts[key] for key in selected], "" if name == "-" else name))
    if len(inputs) > 1:
        rows.append(([totals[key] for key in selected], "total"))
    single = len(rows) == 1 and len(selected) == 1 and not operands
    width = 1 if single else max(len(str(n)) for row, _ in rows for n in row)
    for numbers, name in rows:
        line = " ".join(f"{number:>{width}}" for number in numbers)
        invocation.out(f"{line} {name}".rstrip() + "\n")
    return status


@command("grep", "egrep", "fgrep")
def grep(invocation: Invocation) -> int:
    options, operands = split_options(
        invocation.args[1:], "eABCm", long_with_value=("color", "colour")
    )
    if "e" in options:
        pattern = options["e"]
    elif operands:
        pattern = operands.pop(0)
    else:
        invocation.err("Usage: grep [OPTION]... PATTERNS [FILE]...\n")
        return 2
    insensitive = "i" in options
    invert = "v" in options
    count_only = "c" in options
    names_only = "l" in options
    numbers = "n" in options
    quiet = "q" in options
    only = "o" in options
    whole_word = "w" in options
    alternatives = (
        _alternatives(pattern) if invocation.name == "egrep" or "E" in options else [pattern]
    )
    needles = [encode(item.lower() if insensitive else item) for item in alternatives]
    inputs, status = _inputs(invocation, operands)
    if "r" in options or "R" in options:
        inputs, status = _recursive(invocation, operands or ["."])
    show_names = len(inputs) > 1 or "r" in options or "R" in options
    found = False
    for name, data in inputs:
        matched = 0
        for number, line in enumerate(_lines(data), 1):
            haystack = line.lower() if insensitive else line
            hits = [needle for needle in needles if _contains(haystack, needle, whole_word)]
            if bool(hits) == invert:
                continue
            matched += 1
            found = True
            if quiet:
                return 0
            if count_only or names_only:
                continue
            prefix = (f"{name}:" if show_names else "") + (f"{number}:" if numbers else "")
            if only and not invert:
                for needle in hits:
                    start = haystack.find(needle)
                    invocation.out(encode(prefix) + line[start : start + len(needle)] + b"\n")
            else:
                invocation.out(encode(prefix) + line + b"\n")
        if count_only:
            invocation.out((f"{name}:" if show_names else "") + f"{matched}\n")
        elif names_only and matched:
            invocation.out(name + "\n")
    if status:
        return 2
    return 0 if found else 1


def _alternatives(pattern: str) -> list[str]:
    """Split an extended pattern on ``|`` and drop anchors; the rest stays literal."""
    return [part.strip("^$") for part in pattern.split("|")] or [pattern]


def _contains(haystack: bytes, needle: bytes, whole_word: bool) -> bool:
    if not whole_word:
        return needle in haystack
    start = haystack.find(needle)
    while start >= 0:
        before = haystack[start - 1 : start]
        after = haystack[start + len(needle) : start + len(needle) + 1]
        if not (before.isalnum() or before == b"_") and not (after.isalnum() or after == b"_"):
            return True
        start = haystack.find(needle, start + 1)
    return False


def _recursive(invocation: Invocation, roots: list[str]) -> tuple[list[tuple[str, bytes]], int]:
    result: list[tuple[str, bytes]] = []
    status = 0
    for root in roots:
        try:
            for path, node in invocation.fs.walk(root, invocation.cwd):
                if node.is_file and len(result) < 2000:
                    result.append((path, node.data))
        except FilesystemError as error:
            invocation.err(f"grep: {root}: {error.message}\n")
            status = 2
    return result, status


@command("sort")
def sort(invocation: Invocation) -> int:
    options, operands = split_options(invocation.args[1:], "ktTo")
    inputs, status = _inputs(invocation, operands)
    lines = [line for _, data in inputs for line in _lines(data)]
    separator = encode(options["t"]) if options.get("t") else None
    field = parse_int(options.get("k", "").split(",")[0].split(".")[0]) if "k" in options else None

    def key(line: bytes) -> tuple[float, bytes]:
        value = line
        if field:
            parts = line.split(separator) if separator else line.split()
            value = parts[field - 1] if len(parts) >= field else b""
        if "n" in options or "h" in options:
            digits = value.strip().split(b" ")[0]
            try:
                return float(digits.rstrip(b"KMGkmg") or b"0"), value
            except ValueError:
                return 0.0, value
        return 0.0, value.lower() if "f" in options else value

    lines.sort(key=key, reverse="r" in options)
    if "u" in options:
        unique: list[bytes] = []
        for line in lines:
            if not unique or unique[-1] != line:
                unique.append(line)
        lines = unique
    invocation.out(_join(lines))
    return status


@command("uniq")
def uniq(invocation: Invocation) -> int:
    options, operands = split_options(invocation.args[1:])
    inputs, status = _inputs(invocation, operands[:1])
    groups: list[tuple[bytes, int]] = []
    for line in _lines(inputs[0][1] if inputs else b""):
        if groups and groups[-1][0] == line:
            groups[-1] = (line, groups[-1][1] + 1)
        else:
            groups.append((line, 1))
    for line, count in groups:
        if "d" in options and count < 2:
            continue
        if "u" in options and count > 1:
            continue
        invocation.out((encode(f"{count:7d} ") if "c" in options else b"") + line + b"\n")
    return status


@command("cut")
def cut(invocation: Invocation) -> int:
    options, operands = split_options(invocation.args[1:], "dfcb")
    inputs, status = _inputs(invocation, operands)
    spec = options.get("f") or options.get("c") or options.get("b")
    if spec is None:
        return invocation.fail("you must specify a list of bytes, characters, or fields", 1)
    selected = _ranges(spec)
    if selected is None:
        return invocation.fail(f"invalid field value '{spec}'")
    delimiter = encode(options.get("d", "\t")[:1] or "\t")
    for _, data in inputs:
        for line in _lines(data):
            if "f" in options:
                if delimiter not in line and "s" not in options:
                    invocation.out(line + b"\n")
                    continue
                if delimiter not in line:
                    continue
                fields = line.split(delimiter)
                chosen = [fields[i] for i in range(len(fields)) if _selected(selected, i + 1)]
                invocation.out(delimiter.join(chosen) + b"\n")
            else:
                text = decode(line) if "c" in options else line.decode("latin-1")
                chars = "".join(c for i, c in enumerate(text, 1) if _selected(selected, i))
                invocation.out(encode(chars) if "c" in options else chars.encode("latin-1"))
                invocation.out(b"\n")
    return status


def _ranges(spec: str) -> list[tuple[int, int]] | None:
    result: list[tuple[int, int]] = []
    for part in spec.split(","):
        start_text, has_dash, end_text = part.partition("-")
        start = parse_int(start_text) if start_text else 1
        end = (parse_int(end_text) if end_text else 1 << 30) if has_dash else start
        if start is None or end is None or start < 1:
            return None
        result.append((start, end))
    return result


def _selected(ranges: list[tuple[int, int]], position: int) -> bool:
    return any(start <= position <= end for start, end in ranges)


@command("tr")
def tr(invocation: Invocation) -> int:
    options, operands = split_options(invocation.args[1:])
    if not operands:
        return invocation.fail("missing operand")
    source = _tr_set(operands[0])
    data = decode(invocation.stdin)
    if "d" in options:
        invocation.out("".join(char for char in data if char not in source))
        return 0
    if len(operands) < 2:
        if "s" in options:
            invocation.out(_squeeze(data, set(source)))
            return 0
        return invocation.fail(f"missing operand after '{operands[0]}'")
    target = _tr_set(operands[1])
    if not target:
        return invocation.fail("when not truncating set1, string2 must be non-empty")
    target = target + target[-1] * max(0, len(source) - len(target))
    table = {ord(a): b for a, b in zip(source, target, strict=False)}
    result = data.translate(table)
    if "s" in options:
        result = _squeeze(result, set(target))
    invocation.out(result)
    return 0


def _tr_set(spec: str) -> str:
    classes = {
        "[:lower:]": "abcdefghijklmnopqrstuvwxyz",
        "[:upper:]": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "[:digit:]": "0123456789",
        "[:space:]": " \t\n\r\f\v",
        "[:alpha:]": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
    }
    for name, chars in classes.items():
        spec = spec.replace(name, chars)
    spec = spec.replace("\\n", "\n").replace("\\t", "\t").replace("\\r", "\r")
    result: list[str] = []
    index = 0
    while index < len(spec):
        if index + 2 < len(spec) and spec[index + 1] == "-":
            start, end = ord(spec[index]), ord(spec[index + 2])
            if start <= end and end - start < 512:
                result.extend(chr(code) for code in range(start, end + 1))
                index += 3
                continue
        result.append(spec[index])
        index += 1
    return "".join(result[:4096])


def _squeeze(text: str, characters: set[str]) -> str:
    result: list[str] = []
    for char in text:
        if result and char == result[-1] and char in characters:
            continue
        result.append(char)
    return "".join(result)


@command("awk", "mawk", "gawk")
def awk(invocation: Invocation) -> int:
    """Support the common ``awk '{print $N}'`` and ``awk -F: '{print $1}'`` forms."""
    options, operands = split_options(invocation.args[1:], "Fv")
    if not operands:
        invocation.err("usage: awk [-F value] [-v var=value] [--] 'program text' [file ...]\n")
        return 2
    program, files = operands[0], operands[1:]
    separator = options.get("F")
    if separator == "\\t":
        separator = "\t"
    inputs, status = _inputs(invocation, files)
    body = program.strip()
    condition = ""
    if "{" in body and body.endswith("}"):
        condition, _, body = body.partition("{")
        body = body[:-1].strip()
        condition = condition.strip()
    statements = [s.strip() for s in body.split(";") if s.strip()] or ["print"]
    number = 0
    for _, data in inputs:
        for raw in _lines(data):
            number += 1
            line = decode(raw)
            fields = line.split(separator) if separator else line.split()
            if condition and not _awk_condition(condition, line, fields, number):
                continue
            for statement in statements:
                if statement.startswith("print"):
                    invocation.out(_awk_print(statement[5:].strip(), line, fields, number) + "\n")
    return status


def _awk_value(term: str, line: str, fields: list[str], number: int) -> str:
    term = term.strip()
    if term == "$0":
        return line
    if term.startswith("$"):
        if term[1:] == "NF":
            return fields[-1] if fields else ""
        index = parse_int(term[1:])
        if index is None or index < 1:
            return ""
        return fields[index - 1] if index <= len(fields) else ""
    if term == "NF":
        return str(len(fields))
    if term == "NR":
        return str(number)
    if len(term) >= 2 and term[0] == term[-1] == '"':
        return term[1:-1].replace("\\t", "\t").replace("\\n", "\n")
    return term if term.isdigit() else ""


def _awk_print(arguments: str, line: str, fields: list[str], number: int) -> str:
    if not arguments:
        return line
    terms = _awk_terms(arguments)
    return " ".join(
        "".join(_awk_value(part, line, fields, number) for part in term) for term in terms
    )


def _awk_terms(arguments: str) -> list[list[str]]:
    """Split print arguments on commas; within one argument, adjacent terms concatenate."""
    result: list[list[str]] = []
    current: list[str] = []
    token: list[str] = []
    quoted = False
    for char in arguments:
        if char == '"':
            if not quoted and token:
                current.append("".join(token))
                token = []
            token.append(char)
            if quoted:
                current.append("".join(token))
                token = []
            quoted = not quoted
            continue
        if quoted:
            token.append(char)
            continue
        if char == ",":
            if token:
                current.append("".join(token))
            result.append(current)
            current, token = [], []
        elif char == " ":
            if token:
                current.append("".join(token))
                token = []
        else:
            token.append(char)
    if token:
        current.append("".join(token))
    result.append(current)
    return result


def _awk_condition(condition: str, line: str, fields: list[str], number: int) -> bool:
    if condition.startswith("/") and condition.endswith("/") and len(condition) >= 2:
        return condition[1:-1] in line
    for operator in ("==", "!="):
        if operator in condition:
            left, _, right = condition.partition(operator)
            equal = _awk_value(left, line, fields, number) == _awk_value(
                right, line, fields, number
            )
            return equal if operator == "==" else not equal
    return True


@command("sed")
def sed(invocation: Invocation) -> int:
    """Support ``s/old/new/[g]`` with literal text, ``-n`` and ``-i``."""
    options, operands = split_options(invocation.args[1:], "e")
    script = options.get("e")
    if script is None:
        if not operands:
            invocation.err("Usage: sed [OPTION]... {script-only-if-no-other-script} [input-file]\n")
            return 1
        script = operands.pop(0)
    in_place = "i" in options
    substitution = _sed_substitution(script)
    inputs, status = _inputs(invocation, operands)
    for name, data in inputs:
        text = decode(data)
        if substitution is not None:
            old, new, every = substitution
            if old:
                text = "\n".join(
                    line.replace(old, new) if every else line.replace(old, new, 1)
                    for line in text.split("\n")
                )
        elif script.rstrip().endswith("d"):
            text = ""
        if in_place and name != "-":
            try:
                invocation.fs.write(name, encode(text), invocation.cwd)
            except FilesystemError as error:
                invocation.err(f"sed: couldn't open file {name}: {error.message}\n")
                status = 4
        elif "n" not in options:
            invocation.out(text)
    return status


def _sed_substitution(script: str) -> tuple[str, str, bool] | None:
    if len(script) < 4 or script[0] != "s":
        return None
    delimiter = script[1]
    parts = script[2:].split(delimiter)
    if len(parts) < 3:
        return None
    old, new, flags = parts[0], parts[1], parts[2]
    old = old.lstrip("^").rstrip("$")
    return old.replace("\\" + delimiter, delimiter), new, "g" in flags


@command("xargs")
def xargs(invocation: Invocation) -> int:
    options, operands = split_options(invocation.args[1:], "nIdP")
    if invocation.depth >= MAX_DEPTH:
        return 0
    items = decode(invocation.stdin).split()
    base = operands or ["echo"]
    if "I" in options:
        placeholder = options["I"]
        status = 0
        for item in items[:256]:
            args = [part.replace(placeholder, item) for part in base]
            status = _run(invocation, args)
        return status
    size = parse_int(options.get("n", "")) or len(items) or 1
    status = 0
    if not items:
        return _run(invocation, base)
    for start in range(0, min(len(items), 4096), size):
        status = _run(invocation, base + items[start : start + size])
    return status


def _run(invocation: Invocation, args: list[str]) -> int:
    child = type(invocation)(invocation.shell, list(args), depth=invocation.depth + 1)
    status = invocation.shell.dispatch(child)
    invocation.out(bytes(child.stdout))
    invocation.err(bytes(child.stderr))
    return status


@command("seq")
def seq(invocation: Invocation) -> int:
    numbers = [parse_int(arg) for arg in invocation.args[1:] if not arg.startswith("-s")]
    if not numbers or any(number is None for number in numbers) or len(numbers) > 3:
        return invocation.fail("missing operand")
    values = [number for number in numbers if number is not None]
    first, step, last = 1, 1, values[-1]
    if len(values) >= 2:
        first = values[0]
    if len(values) == 3:
        step = values[1]
    if step == 0:
        return invocation.fail("invalid Zero increment value: '0'")
    lines: list[str] = []
    current = first
    while (current <= last if step > 0 else current >= last) and len(lines) < _MAX_GENERATED_LINES:
        lines.append(str(current))
        current += step
    invocation.out("".join(line + "\n" for line in lines))
    return 0


@command("yes")
def yes(invocation: Invocation) -> int:
    text = " ".join(invocation.args[1:]) or "y"
    line = text + "\n"
    invocation.out(line * max(1, 65_536 // len(line)))
    return 0


@command("nl")
def nl(invocation: Invocation) -> int:
    _, operands = split_options(invocation.args[1:])
    inputs, status = _inputs(invocation, operands)
    number = 0
    for _, data in inputs:
        for line in _lines(data):
            if line.strip():
                number += 1
                invocation.out(encode(f"{number:6d}\t") + line + b"\n")
            else:
                invocation.out(b"\n")
    return status


@command("strings")
def strings(invocation: Invocation) -> int:
    _, operands = split_options(invocation.args[1:])
    inputs, status = _inputs(invocation, operands)
    for _, data in inputs:
        current = bytearray()
        for byte in data:
            if 32 <= byte < 127:
                current.append(byte)
                continue
            if len(current) >= 4:
                invocation.out(bytes(current) + b"\n")
            current.clear()
        if len(current) >= 4:
            invocation.out(bytes(current) + b"\n")
    return status
