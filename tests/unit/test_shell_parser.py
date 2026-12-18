import re

import pytest

from honeypot.deception.shell.arithmetic import ArithmeticError_, evaluate
from honeypot.deception.shell.parser import (
    MAX_LINE_LENGTH,
    Arithmetic,
    Literal_,
    ShellSyntaxError,
    Substitution,
    Variable,
    Word,
    decode_escapes,
    parse,
)


def words(line: str) -> list[list[Word]]:
    """The words of each simple command in ``line``."""
    return [
        command.words
        for and_or in parse(line)
        for pipeline in and_or.pipelines
        for command in pipeline.commands
    ]


def test_lists_pipelines_and_operators() -> None:
    lists = parse("cd /tmp && wget x || curl y; uname -a | grep Linux &")
    assert len(lists) == 2
    first, second = lists
    assert first.operators == ["&&", "||"]
    assert len(first.pipelines) == 3
    assert not first.background
    assert second.background
    assert len(second.pipelines[0].commands) == 2


def test_lines_are_separate_commands() -> None:
    assert len(parse("echo a # comment\r\necho b\n\n")) == 2
    assert len(parse("echo a &&\necho b |\ncat")) == 1
    assert len(parse("(\necho a\n)\necho b")) == 2
    ((echo, quoted),) = words("echo 'a\nb'")
    assert (echo.source, quoted.source) == ("echo", "a\nb")
    loop = [[word.source for word in command] for command in words("for i in 1\ndo\nid\ndone")]
    assert loop == [["for", "i", "in", "1"], ["do", "id"], ["done"]]


def test_here_documents_become_input() -> None:
    lists = parse("cat <<E >x\none\n two\nE\nid")
    assert len(lists) == 2
    here, target = lists[0].pipelines[0].commands[0].redirections
    assert (here.operator, here.target.source) == ("<<<", "one\n two")
    assert target.target.source == "x"
    ((indented,),) = [
        and_or.pipelines[0].commands[0].redirections for and_or in parse("cat <<-'E'\n\ta\n\tE")
    ]
    assert indented.target.source == "a"
    # Without a body there is nothing to read.
    assert parse("cat <<E")[0].pipelines[0].commands[0].redirections[0].operator == "<<"


def test_quoting_is_kept_for_expansion() -> None:
    ((echo, double, single, plain),) = words("""echo "a $HOME b" 'c $d' e""")
    assert echo.literal == "echo"
    assert double.segments == (
        Literal_("a ", True),
        Variable("HOME", True),
        Literal_(" b", True),
    )
    assert single.segments == (Literal_("c $d", True),)
    assert single.literal is None
    assert plain.literal == "e"


def test_substitutions() -> None:
    ((_, dollar, backtick, braces, arithmetic),) = words("echo $(id -u) `whoami` ${HOME} $((1+2))")
    assert dollar.segments == (Substitution("id -u", False),)
    assert backtick.segments == (Substitution("whoami", False),)
    assert braces.segments == (Variable("HOME", False),)
    assert arithmetic.segments == (Arithmetic("1+2", False),)
    assert arithmetic.source == "$((1+2))"


def test_redirections() -> None:
    (and_or,) = parse("cat a 2>/dev/null >> out < in 2>&1")
    command = and_or.pipelines[0].commands[0]
    assert [(item.operator, item.fd) for item in command.redirections] == [
        (">", 2),
        (">>", 1),
        ("<", 0),
        (">&", 2),
    ]
    assert [word.literal for word in command.words] == ["cat", "a"]


@pytest.mark.parametrize(
    ("line", "message"),
    [
        ("echo 'open", "unexpected EOF while looking for matching `''"),
        ('echo "open', "unexpected EOF while looking for matching `\"'"),
        ("echo $(id", "unexpected EOF while looking for matching `)'"),
        ("echo ${a b}", "bad substitution"),
        ("echo x" * (MAX_LINE_LENGTH // 6 + 1), "line too long"),
        ("a;" * 100, "too many commands"),
    ],
)
def test_syntax_errors(line: str, message: str) -> None:
    with pytest.raises(ShellSyntaxError, match=re.escape(message)):
        parse(line)


def test_escapes() -> None:
    assert decode_escapes(r"\x41\101\n\t\\") == "AA\n\t\\"
    assert decode_escapes(r"\0101", octal_prefix=True) == "A"
    # Bytes that are not valid UTF-8 survive as surrogates.
    assert decode_escapes(r"\xff").encode("utf-8", "surrogateescape") == b"\xff"
    ((_, ansi),) = words("echo $'a\\x42c'")
    assert ansi.segments == (Literal_("aBc", True),)


@pytest.mark.parametrize(
    ("expression", "value"),
    [
        ("", 0),
        ("1+2*3", 7),
        ("(1+2)*3", 9),
        ("7/2", 3),
        ("-7/2", -3),
        ("-7%3", -1),
        ("2**10", 1024),
        ("2**3**2", 512),
        ("0x1f + 010", 39),
        ("1<<4 | 1", 17),
        ("5 > 3 && 2 >= 3", 0),
        ("!0 + ~0", 0),
        ("x * 2", 84),
        ("unset + 1", 1),
        ("expr", 3),
        ("9223372036854775807 + 1", -9223372036854775808),
        # Wraps to 64 bits: 3**200 mod 2**64 is below 2**63, so it stays positive.
        ("3**200", pow(3, 200, 1 << 64)),
        ("3**40", 3**40 - (1 << 64)),
    ],
)
def test_arithmetic(expression: str, value: int) -> None:
    variables = {"x": "42", "expr": "1+2"}
    assert evaluate(expression, lambda name: variables.get(name, "")) == value


@pytest.mark.parametrize(
    ("expression", "message"),
    [
        ("1/0", "division by 0"),
        ("1 +", "operand expected"),
        ("(1", "missing `\\)'"),
        ("1 2", "syntax error in expression"),
        ("08", "value too great for base"),
        ("2**-1", "exponent less than 0"),
        ("loop", "nested too deeply"),
        ("-" * 100 + "1", "nested too deeply"),
        ("2" + "**2" * 100, "nested too deeply"),
        ("$(id)", "operand expected"),
    ],
)
def test_arithmetic_errors(expression: str, message: str) -> None:
    with pytest.raises(ArithmeticError_, match=message):
        evaluate(expression, lambda name: "loop" if name == "loop" else "")
