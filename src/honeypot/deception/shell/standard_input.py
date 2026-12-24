"""Tell whether a command line waits for its standard input.

A client that runs a command without a terminal may send a file along, as in
``ssh host 'cat > /tmp/x' < x``. Only commands that read their input make a real server
wait for it, so the honeypot must not wait for the others.
"""

import re

from honeypot.deception.shell.parser import Command, ShellSyntaxError, parse

_SHELLS = frozenset({"sh", "bash", "ash", "dash", "zsh", "ksh"})
_INTERPRETERS = frozenset({"python", "python2", "python3", "perl", "php", "ruby"})
_FILTERS = frozenset(
    {"cat", "base64", "gzip", "gunzip", "zcat", "bunzip2", "xz", "xxd", "uudecode", "head", "tail"}
)
_WRAPPERS = frozenset({"busybox", "sudo", "nohup", "exec", "env", "time", "nice"})


def reads_input(line: str) -> bool:
    """Whether running ``line`` would read what the client sends."""
    try:
        lists = parse(line)
    except (ShellSyntaxError, RecursionError):
        return False
    return any(
        _reads(pipeline.commands[0])
        for item in lists
        for pipeline in item.pipelines
        if pipeline.commands
    )


def _reads(command: Command) -> bool:
    if any(item.operator.startswith("<") and item.fd == 0 for item in command.redirections):
        return False
    words = [word.literal if word.literal is not None else word.source for word in command.words]
    while words and (words[0].rsplit("/", 1)[-1] in _WRAPPERS or "=" in words[0]):
        words.pop(0)
        while words and words[0].startswith("-"):
            words.pop(0)
    if not words:
        return False
    name = words[0].rsplit("/", 1)[-1]
    arguments = words[1:]
    operands = [word for word in arguments if not word.startswith("-")]
    if {"--help", "--version"} & {*arguments}:
        return False
    if name == "tee":
        return True
    if name == "dd":
        return not any(word.startswith("if=") for word in arguments)
    if name in _SHELLS:
        runs_text = any(re.fullmatch(r"-[a-z]*c", word) for word in arguments)
        return "-s" in arguments or (not operands and not runs_text)
    if name in _INTERPRETERS:
        return not operands and not {"-c", "-e", "-r", "-V", "-v"} & {*arguments}
    if name == "tar":
        return _tar_reads(arguments)
    if name in _FILTERS:
        return "-" in arguments or not operands
    return False


def _tar_reads(arguments: list[str]) -> bool:
    """``tar xz`` and ``tar -xzf -`` unpack an archive from the input."""
    if not arguments:
        return False
    options = arguments[0].lstrip("-")
    extracts = "x" in options or "--extract" in arguments
    names_file = any("f" in word.lstrip("-") for word in arguments if word.startswith("-")) or (
        "f" in options
    )
    return extracts and (not names_file or "-" in arguments)
