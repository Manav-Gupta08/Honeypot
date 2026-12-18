"""Parser for the subset of shell syntax the emulator understands.

The parser turns one input line, or the lines of a command sent as a whole, into
lists, and-or chains, pipelines and simple commands. Words keep their quoting so that
expansion can happen later, when variables and command output are known. Control
structures (``if``, ``for``, ``while`` ...) are not parsed: their keywords are handled
when commands run.

Everything is bounded: line length, number of commands and nesting of command
substitutions, so hostile input cannot make parsing expensive.
"""

import re
from dataclasses import dataclass, field
from typing import Literal

MAX_LINE_LENGTH = 4096
MAX_COMMANDS = 64
MAX_WORDS = 256

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_SPECIAL_PARAMETERS = frozenset("?$#@*!0123456789-")
_OPERATORS = ("&&", "||", ";;", ";", "&", "|", "(", ")")
_OPENING_KEYWORDS = frozenset({"do", "then", "else", "{"})
"""Keywords that a command follows, on the same line or the next."""
_REDIRECTIONS = ("<<<", "<<-", "<<", "&>>", "&>", ">>", ">&", ">|", "<&", ">", "<")


class ShellSyntaxError(Exception):
    """The line cannot be parsed. The message matches what bash prints."""


@dataclass(frozen=True)
class Literal_:
    text: str
    quoted: bool


@dataclass(frozen=True)
class Variable:
    name: str
    quoted: bool


@dataclass(frozen=True)
class Substitution:
    source: str
    quoted: bool


@dataclass(frozen=True)
class Arithmetic:
    expression: str
    quoted: bool


Segment = Literal_ | Variable | Substitution | Arithmetic


@dataclass(frozen=True)
class Word:
    segments: tuple[Segment, ...]

    @property
    def literal(self) -> str | None:
        """The word's text when it is a single unquoted literal, else ``None``."""
        if len(self.segments) == 1:
            segment = self.segments[0]
            if isinstance(segment, Literal_) and not segment.quoted:
                return segment.text
        return None

    @property
    def source(self) -> str:
        """An approximation of the word as typed, for display."""
        parts = []
        for segment in self.segments:
            if isinstance(segment, Literal_):
                parts.append(segment.text)
            elif isinstance(segment, Variable):
                parts.append(f"${{{segment.name}}}")
            elif isinstance(segment, Arithmetic):
                parts.append(f"$(({segment.expression}))")
            else:
                parts.append(f"$({segment.source})")
        return "".join(parts)


@dataclass(frozen=True)
class Redirection:
    operator: str
    """One of ``>``, ``>>``, ``<``, ``<<``, ``<<-``, ``<<<``, ``&>``, ``&>>``, ``>&``, ``<&``."""
    fd: int
    target: Word


@dataclass
class Command:
    words: list[Word] = field(default_factory=list)
    redirections: list[Redirection] = field(default_factory=list)


@dataclass
class Pipeline:
    commands: list[Command]


@dataclass
class AndOr:
    pipelines: list[Pipeline]
    operators: list[Literal["&&", "||"]]
    background: bool = False


@dataclass(frozen=True)
class _Operator:
    value: str


@dataclass(frozen=True)
class _Redirect:
    operator: str
    fd: int


_Token = Word | _Operator | _Redirect


def parse(line: str) -> list[AndOr]:
    """Parse one line into its and-or lists."""
    if len(line) > MAX_LINE_LENGTH:
        raise ShellSyntaxError("line too long")
    tokens = _Lexer(line).tokens()
    return _parse_tokens(tokens)


def _parse_tokens(tokens: list[_Token]) -> list[AndOr]:
    lists: list[AndOr] = []
    pipelines: list[Pipeline] = []
    operators: list[Literal["&&", "||"]] = []
    commands: list[Command] = []
    current = Command()
    count = 0
    pending: str | None = None
    """An operator that still needs a command after it."""

    def finish_command(token: str) -> None:
        nonlocal current, count
        if not current.words and not current.redirections:
            raise ShellSyntaxError(f"syntax error near unexpected token `{token}'")
        commands.append(current)
        current = Command()
        count += 1
        if count > MAX_COMMANDS:
            raise ShellSyntaxError("too many commands")

    def finish_pipeline(token: str) -> None:
        nonlocal commands
        finish_command(token)
        pipelines.append(Pipeline(commands))
        commands = []

    def finish_list(token: str, background: bool) -> None:
        nonlocal pipelines, operators
        finish_pipeline(token)
        lists.append(AndOr(pipelines, operators, background))
        pipelines = []
        operators = []

    index = 0
    while index < len(tokens):
        token = tokens[index]
        index += 1
        if isinstance(token, Word):
            if len(current.words) >= MAX_WORDS:
                raise ShellSyntaxError("too many words")
            current.words.append(token)
            pending = None
            continue
        if isinstance(token, _Redirect):
            if index >= len(tokens) or not isinstance(tokens[index], Word):
                following = tokens[index] if index < len(tokens) else None
                shown = following.value if isinstance(following, _Operator) else "newline"
                raise ShellSyntaxError(f"syntax error near unexpected token `{shown}'")
            target = tokens[index]
            if not isinstance(target, Word):  # pragma: no cover - checked above
                raise ShellSyntaxError("syntax error")
            index += 1
            current.redirections.append(Redirection(token.operator, token.fd, target))
            pending = None
            continue
        value = token.value
        if value in ("(", ")"):
            # Subshells and groups run in the current shell.
            continue
        if value == ";;":
            raise ShellSyntaxError("syntax error near unexpected token `;;'")
        if value == "|":
            finish_command(value)
            pending = value
        elif value in ("&&", "||"):
            finish_pipeline(value)
            operators.append("&&" if value == "&&" else "||")
            pending = value
        elif value in (";", "&"):
            before = tokens[index - 2] if index > 1 else None
            if before == _Operator(")") and not (current.words or current.redirections):
                # The command in the parentheses has already ended.
                continue
            finish_list(value, background=value == "&")
            pending = None
    if pending is not None:
        raise ShellSyntaxError("syntax error: unexpected end of file")
    if current.words or current.redirections:
        finish_list("newline", background=False)
    elif pipelines or commands:
        raise ShellSyntaxError("syntax error: unexpected end of file")
    return lists


class _Lexer:
    def __init__(self, text: str) -> None:
        self.text = text
        self.position = 0
        self.result: list[_Token] = []
        self.segments: list[Segment] = []
        self.buffer: list[str] = []
        self.in_word = False
        self.line_start = 0
        """Index of the first token of the current line."""

    def tokens(self) -> list[_Token]:
        text = self.text
        while self.position < len(text):
            char = text[self.position]
            if char in " \t\r":
                self._end_word()
                self.position += 1
            elif char == "\n":
                self._end_word()
                self.position += 1
                self._end_line()
            elif char == "#" and not self.in_word:
                end = text.find("\n", self.position)
                self.position = len(text) if end < 0 else end
            elif char == "'":
                self._single_quoted()
            elif char == '"':
                self._double_quoted()
            elif char == "\\":
                self._escape()
            elif char == "$":
                self._dollar(quoted=False)
            elif char == "`":
                self._backtick(quoted=False)
            elif self._operator():
                continue
            else:
                self._literal(char)
                self.position += 1
        self._end_word()
        return self.result

    # Lines

    def _end_line(self) -> None:
        """Read here-documents and end the command, unless it continues."""
        for index in range(self.line_start, len(self.result) - 1):
            token = self.result[index]
            delimiter = self.result[index + 1]
            if (
                isinstance(token, _Redirect)
                and token.operator in ("<<", "<<-")
                and isinstance(delimiter, Word)
            ):
                body = self._here_document(delimiter.source, tabs=token.operator == "<<-")
                if body is not None:
                    # A here-string adds the final newline itself.
                    self.result[index] = _Redirect("<<<", token.fd)
                    self.result[index + 1] = Word((Literal_(body, True),))
        if self.result and not self._continues():
            self.result.append(_Operator(";"))
        self.line_start = len(self.result)

    def _here_document(self, delimiter: str, *, tabs: bool) -> str | None:
        """The lines up to the delimiter, or ``None`` if there are none."""
        lines = []
        while self.position < len(self.text):
            line, _, _ = self.text[self.position :].partition("\n")
            self.position += len(line) + 1
            line = line.lstrip("\t") if tabs else line
            if line == delimiter:
                break
            lines.append(line)
        return "\n".join(lines) if lines else None

    def _continues(self) -> bool:
        """Whether the command goes on after the end of this line."""
        last = self.result[-1]
        if isinstance(last, _Operator):
            return last.value != ")"
        before = self.result[-2] if len(self.result) > 1 else None
        starts = before is None or isinstance(before, _Operator)
        return isinstance(last, Word) and starts and last.literal in _OPENING_KEYWORDS

    # Words

    def _literal(self, text: str, *, quoted: bool = False) -> None:
        self.in_word = True
        if self.buffer and quoted != self._buffer_quoted:
            self._flush()
        self._buffer_quoted = quoted
        self.buffer.append(text)

    _buffer_quoted = False

    def _flush(self) -> None:
        if self.buffer:
            self.segments.append(Literal_("".join(self.buffer), self._buffer_quoted))
            self.buffer = []

    def _segment(self, segment: Segment) -> None:
        self._flush()
        self.in_word = True
        self.segments.append(segment)

    def _end_word(self) -> None:
        self._flush()
        if self.in_word:
            self.result.append(Word(tuple(self.segments)))
        self.segments = []
        self.in_word = False

    def _single_quoted(self) -> None:
        end = self.text.find("'", self.position + 1)
        if end < 0:
            raise ShellSyntaxError("unexpected EOF while looking for matching `''")
        self._literal(self.text[self.position + 1 : end], quoted=True)
        self.position = end + 1

    def _double_quoted(self) -> None:
        text = self.text
        self.position += 1
        self._literal("", quoted=True)
        while True:
            if self.position >= len(text):
                raise ShellSyntaxError("unexpected EOF while looking for matching `\"'")
            char = text[self.position]
            if char == '"':
                self.position += 1
                return
            if char == "\\" and self.position + 1 < len(text):
                following = text[self.position + 1]
                if following in '$`"\\':
                    self._literal(following, quoted=True)
                    self.position += 2
                    continue
                if following == "\n":
                    self.position += 2
                    continue
                self._literal(char, quoted=True)
                self.position += 1
            elif char == "$":
                self._dollar(quoted=True)
            elif char == "`":
                self._backtick(quoted=True)
            else:
                self._literal(char, quoted=True)
                self.position += 1

    def _escape(self) -> None:
        if self.position + 1 >= len(self.text):
            self.position += 1
            return
        following = self.text[self.position + 1]
        if following != "\n":
            self._literal(following, quoted=True)
        self.position += 2

    def _dollar(self, *, quoted: bool) -> None:
        text = self.text
        start = self.position + 1
        following = text[start] if start < len(text) else ""
        if following == "(":
            if text.startswith("((", start):
                inner = _matching(text, start + 1, "(", ")")
                end = _matching_close(text, inner)
                self._segment(Arithmetic(text[start + 2 : inner], quoted))
                self.position = end + 1
                return
            end = _matching(text, start, "(", ")")
            self._segment(Substitution(text[start + 1 : end], quoted))
            self.position = end + 1
            return
        if following == "{":
            end = text.find("}", start)
            if end < 0:
                raise ShellSyntaxError("bad substitution")
            name = text[start + 1 : end]
            match = _NAME.fullmatch(name)
            if not match and not (len(name) == 1 and name in _SPECIAL_PARAMETERS):
                raise ShellSyntaxError(f"${{{name}}}: bad substitution")
            self._segment(Variable(name, quoted))
            self.position = end + 1
            return
        if following == "'" and not quoted:
            end = _ansi_end(text, start + 1)
            self._literal(decode_escapes(text[start + 1 : end]), quoted=True)
            self.position = end + 1
            return
        if following and following in _SPECIAL_PARAMETERS:
            self._segment(Variable(following, quoted))
            self.position = start + 1
            return
        match = _NAME.match(text, start)
        if match:
            self._segment(Variable(match.group(0), quoted))
            self.position = match.end()
            return
        self._literal("$", quoted=quoted)
        self.position = start

    def _backtick(self, *, quoted: bool) -> None:
        text = self.text
        position = self.position + 1
        source: list[str] = []
        while position < len(text) and text[position] != "`":
            if text[position] == "\\" and position + 1 < len(text) and text[position + 1] in "`$\\":
                source.append(text[position + 1])
                position += 2
                continue
            source.append(text[position])
            position += 1
        if position >= len(text):
            raise ShellSyntaxError("unexpected EOF while looking for matching ``'")
        self._segment(Substitution("".join(source), quoted))
        self.position = position + 1

    def _operator(self) -> bool:
        text = self.text
        # A word made only of digits right before a redirection is a file descriptor.
        fd: int | None = None
        if self.in_word and not self.segments and self.buffer and not self._buffer_quoted:
            word = "".join(self.buffer)
            if word.isdigit() and len(word) <= 2 and text.startswith((">", "<"), self.position):
                fd = int(word)
        for operator in _REDIRECTIONS:
            if text.startswith(operator, self.position):
                if fd is not None:
                    self.buffer = []
                    self.in_word = False
                self._end_word()
                self.position += len(operator)
                default = 0 if operator.startswith("<") else 1
                if operator in ("&>", "&>>"):
                    default = 1
                chosen = default if fd is None else fd
                # ``2>&1`` and similar are written as one token in practice.
                if operator in (">&", "<&"):
                    match = re.match(r"\d{1,2}|-", text[self.position :])
                    if match:
                        self.position += match.end()
                        self.result.append(_Redirect(operator, chosen))
                        self.result.append(Word((Literal_(match.group(0), False),)))
                        return True
                    if operator == ">&":
                        self.result.append(_Redirect("&>", 1))
                        return True
                self.result.append(_Redirect(operator, chosen))
                return True
        for operator in _OPERATORS:
            if text.startswith(operator, self.position):
                self._end_word()
                self.result.append(_Operator(operator))
                self.position += len(operator)
                return True
        return False


def _matching(text: str, start: int, opening: str, closing: str) -> int:
    """Return the index of the bracket that closes the one at ``start``."""
    depth = 0
    position = start
    quote = ""
    while position < len(text):
        char = text[position]
        if quote:
            if char == "\\" and quote == '"':
                position += 2
                continue
            if char == quote:
                quote = ""
        elif char in "'\"":
            quote = char
        elif char == "\\":
            position += 2
            continue
        elif char == opening:
            depth += 1
        elif char == closing:
            depth -= 1
            if depth == 0:
                return position
        position += 1
    raise ShellSyntaxError(f"unexpected EOF while looking for matching `{closing}'")


def _matching_close(text: str, end: int) -> int:
    if end + 1 < len(text) and text[end + 1] == ")":
        return end + 1
    raise ShellSyntaxError("unexpected EOF while looking for matching `)'")


def _ansi_end(text: str, start: int) -> int:
    position = start
    while position < len(text):
        if text[position] == "\\":
            position += 2
            continue
        if text[position] == "'":
            return position
        position += 1
    raise ShellSyntaxError("unexpected EOF while looking for matching `''")


_SIMPLE_ESCAPES = {
    "a": "\a",
    "b": "\b",
    "e": "\x1b",
    "E": "\x1b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    "'": "'",
    '"': '"',
}


def _byte(value: int) -> str:
    return chr(value) if value < 0x80 else chr(0xDC00 + value)


def decode_escapes(text: str, *, octal_prefix: bool = False) -> str:
    """Decode backslash escapes as ``echo -e`` and ``$'...'`` do.

    Bytes above 0x7F from ``\\xHH`` and octal escapes are returned as the
    surrogates that ``surrogateescape`` uses, so encoding the result with that
    error handler gives back the exact bytes.
    """
    result: list[str] = []
    position = 0
    length = len(text)
    while position < length:
        char = text[position]
        if char != "\\" or position + 1 >= length:
            result.append(char)
            position += 1
            continue
        following = text[position + 1]
        if following in _SIMPLE_ESCAPES:
            result.append(_SIMPLE_ESCAPES[following])
            position += 2
        elif following == "x":
            match = re.match(r"[0-9A-Fa-f]{1,2}", text[position + 2 : position + 4])
            if match:
                result.append(_byte(int(match.group(0), 16)))
                position += 2 + match.end()
            else:
                result.append("\\x")
                position += 2
        elif following == "0" or (following in "1234567" and not octal_prefix):
            begin = position + 2 if following == "0" and octal_prefix else position + 1
            match = re.match(r"[0-7]{1,3}", text[begin : begin + 3])
            if match:
                result.append(_byte(int(match.group(0), 8) & 0xFF))
                position = begin + match.end()
            else:
                result.append("\0")
                position += 2
        elif following == "c" and octal_prefix:
            break
        else:
            result.append("\\" + following)
            position += 2
    return "".join(result)
