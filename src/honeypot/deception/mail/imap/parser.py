"""Parsing IMAP commands, and the sequence sets and search keys they carry.

Every limit here is explicit, because the input is attacker-controlled: commands have
a bounded number of tokens and nesting, and sequence sets a bounded number of items.
"""

import re

MAX_TOKENS = 1000
MAX_DEPTH = 8
MAX_SET_ITEMS = 1000

Token = str | list["Token"]


class ParseError(Exception):
    """The command is not valid IMAP syntax."""


class Atom(str):
    """A token that was not quoted, so ``NIL`` and flags keep their meaning."""

    __slots__ = ()


_ATOM_END = frozenset(' ()"\r\n\t')


def tokenize(line: str) -> list[Token]:
    """Split the arguments of a command into atoms, quoted strings and lists."""
    stack: list[list[Token]] = [[]]
    count = 0
    index = 0
    length = len(line)
    while index < length:
        char = line[index]
        if char in " \t":
            index += 1
            continue
        count += 1
        if count > MAX_TOKENS:
            raise ParseError("too many arguments")
        if char == "(":
            if len(stack) > MAX_DEPTH:
                raise ParseError("lists nested too deeply")
            child: list[Token] = []
            stack[-1].append(child)
            stack.append(child)
            index += 1
        elif char == ")":
            if len(stack) == 1:
                raise ParseError("unbalanced parenthesis")
            stack.pop()
            index += 1
        elif char == '"':
            index += 1
            chars: list[str] = []
            while True:
                if index >= length:
                    raise ParseError("unterminated string")
                char = line[index]
                if char == "\\" and index + 1 < length:
                    chars.append(line[index + 1])
                    index += 2
                elif char == '"':
                    index += 1
                    break
                else:
                    chars.append(char)
                    index += 1
            stack[-1].append("".join(chars))
        else:
            start = index
            while index < length and line[index] not in _ATOM_END:
                if line[index] == "[":
                    close = line.find("]", index)
                    if close < 0:
                        raise ParseError("unterminated section")
                    index = close
                index += 1
            stack[-1].append(Atom(line[start:index]))
    if len(stack) != 1:
        raise ParseError("unbalanced parenthesis")
    return stack[0]


_SET_PART = re.compile(r"^(\d{1,10}|\*)(?::(\d{1,10}|\*))?$")


def parse_set(text: str, maximum: int) -> list[int] | None:
    """The numbers of a sequence set such as ``1:3,5,*``; ``None`` if it is malformed.

    Numbers above ``maximum`` are dropped, and ``*`` means ``maximum``.
    """
    numbers: list[int] = []
    parts = text.split(",")
    if len(parts) > MAX_SET_ITEMS:
        return None
    for part in parts:
        match = _SET_PART.match(part)
        if match is None:
            return None
        low = maximum if match.group(1) == "*" else int(match.group(1))
        high = low
        if match.group(2) is not None:
            high = maximum if match.group(2) == "*" else int(match.group(2))
        if low > high:
            low, high = high, low
        low = max(low, 1)
        high = min(high, maximum)
        numbers.extend(range(low, high + 1))
        if len(numbers) > MAX_SET_ITEMS * 10:
            return None
    return numbers
