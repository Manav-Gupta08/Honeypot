"""The commands the shell emulator knows, by name.

Importing this package registers every command module.
"""

from honeypot.deception.shell.commands import builtins, containers, files, network, system, text
from honeypot.deception.shell.commands.base import COMMANDS, MISSING_COMMANDS, CommandSpec

__all__ = [
    "COMMANDS",
    "MISSING_COMMANDS",
    "CommandSpec",
    "builtins",
    "containers",
    "files",
    "network",
    "system",
    "text",
]
