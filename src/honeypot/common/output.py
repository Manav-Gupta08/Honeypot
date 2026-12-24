"""Helpers for commands that print to a terminal."""

import argparse
from collections.abc import Sequence

from honeypot.common.text import escape_control


def positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def print_table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> None:
    """Print rows in aligned columns, with control characters made visible."""
    cleaned = [[escape_control(str(cell)) for cell in row] for row in rows]
    widths = [len(header) for header in headers]
    for row in cleaned:
        widths = [max(width, len(cell)) for width, cell in zip(widths, row, strict=True)]
    for line in ([str(header) for header in headers], *cleaned):
        cells = (cell.ljust(width) for cell, width in zip(line, widths, strict=True))
        print("  ".join(cells).rstrip())
