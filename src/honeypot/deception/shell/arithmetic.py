"""Integer arithmetic for ``$(( ... ))``.

Supports what scripts commonly use: decimal, hexadecimal and octal numbers, variable
names, parentheses, unary ``+ - ! ~``, ``** * / % + - << >> < <= > >= == != & ^ |
&& ||``. Values wrap to signed 64 bits as in bash. Evaluation is bounded by the
length of the expression and a nesting limit, and ``**`` is computed modulo 2**64,
so no expression can take long or produce a huge number.
"""

import re
from collections.abc import Callable

MAX_NESTING = 32
_BITS = 64
_MODULUS = 1 << _BITS
_TOKEN = re.compile(
    r"(0[xX][0-9A-Fa-f]+|[0-9]+)|([A-Za-z_][A-Za-z0-9_]{0,63})"
    r"|(\*\*|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%()<>!~&^|])"
)
_BINARY: list[tuple[str, ...]] = [
    ("||",),
    ("&&",),
    ("|",),
    ("^",),
    ("&",),
    ("==", "!="),
    ("<", "<=", ">", ">="),
    ("<<", ">>"),
    ("+", "-"),
    ("*", "/", "%"),
]


class ArithmeticError_(Exception):
    """The expression is invalid. The message reads like bash's."""


def _wrap(value: int) -> int:
    value %= _MODULUS
    return value - _MODULUS if value >= _MODULUS >> 1 else value


def _number(text: str, expression: str) -> int:
    if text[:2] in ("0x", "0X"):
        return _wrap(int(text[2:], 16))
    if len(text) > 1 and text.startswith("0"):
        if any(digit in "89" for digit in text):
            raise ArithmeticError_(
                f'{expression}: value too great for base (error token is "{text}")'
            )
        return _wrap(int(text, 8))
    return _wrap(int(text))


def _tokenize(expression: str) -> list[str]:
    tokens: list[str] = []
    text = expression
    position = 0
    while True:
        while position < len(text) and text[position].isspace():
            position += 1
        if position == len(text):
            break
        match = _TOKEN.match(text, position)
        if match is None:
            rest = text[position:].strip()
            raise ArithmeticError_(
                f'{expression}: syntax error: operand expected (error token is "{rest}")'
            )
        tokens.append(match.group(match.lastindex or 0))
        position = match.end()
    return tokens


class _Parser:
    def __init__(self, expression: str, lookup: Callable[[str], str], *, nesting: int = 0) -> None:
        self.expression = expression
        self.tokens = _tokenize(expression)
        self.position = 0
        self.lookup = lookup
        self.nesting = nesting

    def error(self, message: str) -> ArithmeticError_:
        rest = " ".join(self.tokens[self.position :])
        return ArithmeticError_(f'{self.expression}: {message} (error token is "{rest}")')

    def peek(self) -> str | None:
        return self.tokens[self.position] if self.position < len(self.tokens) else None

    def take(self) -> str:
        token = self.tokens[self.position]
        self.position += 1
        return token

    def parse(self) -> int:
        if not self.tokens:
            return 0
        value = self.binary(0)
        if self.peek() is not None:
            raise self.error("syntax error in expression")
        return value

    def binary(self, level: int) -> int:
        if level == len(_BINARY):
            return self.power()
        left = self.binary(level + 1)
        while self.peek() in _BINARY[level]:
            operator = self.take()
            right = self.binary(level + 1)
            left = self.apply(operator, left, right)
        return left

    def power(self) -> int:
        base = self.unary()
        if self.peek() == "**":
            self.take()
            self.enter()
            exponent = self.power()
            self.nesting -= 1
            if exponent < 0:
                raise self.error("exponent less than 0")
            return _wrap(pow(base, exponent, _MODULUS))
        return base

    def unary(self) -> int:
        symbol = self.peek()
        if symbol in ("+", "-", "!", "~"):
            self.take()
            self.enter()
            value = self.unary()
            self.nesting -= 1
            if symbol == "-":
                return _wrap(-value)
            if symbol == "!":
                return int(value == 0)
            if symbol == "~":
                return _wrap(~value)
            return value
        return self.primary()

    def primary(self) -> int:
        symbol = self.peek()
        if symbol is None:
            raise self.error("syntax error: operand expected")
        self.take()
        if symbol == "(":
            self.enter()
            value = self.binary(0)
            self.nesting -= 1
            if self.peek() != ")":
                raise self.error("missing `)'")
            self.take()
            return value
        if symbol[0].isdigit():
            return _number(symbol, self.expression)
        if symbol[0].isalpha() or symbol[0] == "_":
            return self.variable(symbol)
        self.position -= 1
        raise self.error("syntax error: operand expected")

    def variable(self, name: str) -> int:
        # As in bash, a variable's value is itself evaluated as an expression.
        self.enter()
        value = _Parser(self.lookup(name), self.lookup, nesting=self.nesting).parse()
        self.nesting -= 1
        return value

    def enter(self) -> None:
        self.nesting += 1
        if self.nesting > MAX_NESTING:
            raise self.error("expression nested too deeply")

    def apply(self, operator: str, left: int, right: int) -> int:
        if operator in ("/", "%"):
            if right == 0:
                raise ArithmeticError_(
                    f'{self.expression}: division by 0 (error token is "{right}")'
                )
            quotient = abs(left) // abs(right)
            if (left < 0) != (right < 0):
                quotient = -quotient
            return _wrap(quotient if operator == "/" else left - quotient * right)
        if operator in ("<<", ">>"):
            shift = right % _BITS
            return _wrap(left << shift if operator == "<<" else left >> shift)
        results = {
            "+": lambda: left + right,
            "-": lambda: left - right,
            "*": lambda: left * right,
            "<": lambda: int(left < right),
            "<=": lambda: int(left <= right),
            ">": lambda: int(left > right),
            ">=": lambda: int(left >= right),
            "==": lambda: int(left == right),
            "!=": lambda: int(left != right),
            "&": lambda: left & right,
            "^": lambda: left ^ right,
            "|": lambda: left | right,
            "&&": lambda: int(bool(left) and bool(right)),
            "||": lambda: int(bool(left) or bool(right)),
        }
        return _wrap(results[operator]())


def evaluate(expression: str, lookup: Callable[[str], str]) -> int:
    """Evaluate ``expression``; ``lookup`` returns a variable's value."""
    return _Parser(expression, lookup).parse()
