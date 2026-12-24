"""The ``honeypot samples`` commands, which work on the quarantine."""

import argparse
import asyncio
import hashlib
import json
import os
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Any

from honeypot.collection.index import SampleIndex, SampleRecord
from honeypot.collection.quarantine import Quarantine
from honeypot.common.errors import StorageError
from honeypot.common.output import positive_int, print_table
from honeypot.common.text import escape_control
from honeypot.config.loader import load_config
from honeypot.config.models import AnalysisConfig, CollectionConfig
from honeypot.malware_analysis.report import AnalysisReport
from honeypot.malware_analysis.runner import AnalysisError, AnalysisLimits, SampleAnalyzer
from honeypot.malware_analysis.scanner import compile_rules

DEFAULT_QUARANTINE = Path("var") / "quarantine"
MAX_ANALYSES = 4
MAX_LISTED = 20
"""Entries of each kind that ``samples show`` prints. ``--json`` gives all of them."""


def add_parser(commands: Any) -> None:
    """Add ``samples`` and its subcommands to the parser of ``honeypot``."""
    samples = commands.add_parser("samples", help="work with collected files")
    actions = samples.add_subparsers(dest="samples_command", required=True)

    listing = actions.add_parser("list", help="list the samples seen last")
    _add_location(listing)
    listing.add_argument("--verdict", choices=("malicious", "suspicious", "unknown"))
    listing.add_argument("--type", help="filter by file type, such as elf")
    listing.add_argument("--source-ip", help="filter by an address that sent the sample")
    listing.add_argument("--limit", type=positive_int, default=50)
    listing.add_argument("--json", action="store_true", help="print one JSON object per line")
    listing.set_defaults(handler=command_list)

    show = actions.add_parser("show", help="show a sample, its report and related samples")
    _add_location(show)
    _add_sample(show)
    show.add_argument("--json", action="store_true", help="print one JSON object")
    show.set_defaults(handler=command_show)

    export = actions.add_parser("export", help="write the original content of a sample to a file")
    _add_location(export)
    _add_sample(export)
    export.add_argument("output", type=Path, help="file to create; an existing one is kept")
    export.set_defaults(handler=command_export)

    delete = actions.add_parser("delete", help="delete samples and what is known about them")
    _add_location(delete)
    delete.add_argument("samples", nargs="+", metavar="SHA256", help="SHA-256 or its start")
    delete.set_defaults(handler=command_delete)

    rescan = actions.add_parser(
        "rescan", help="analyse stored samples again whose report is missing or out of date"
    )
    _add_location(rescan)
    rescan.add_argument("--all", action="store_true", help="analyse every stored sample again")
    rescan.set_defaults(handler=command_rescan)

    analyze = actions.add_parser("analyze", help="analyse files without collecting them")
    analyze.add_argument("files", nargs="+", type=Path, metavar="FILE")
    analyze.add_argument("-c", "--config", type=Path, help="use the rules of a configuration file")
    analyze.add_argument(
        "--rules",
        type=Path,
        action="append",
        default=[],
        metavar="PATH",
        help="YARA rule file or directory to use as well; may be given more than once",
    )
    analyze.add_argument("--json", action="store_true", help="print one JSON object per line")
    analyze.set_defaults(handler=command_analyze)


def _add_location(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--directory", type=Path, help=f"quarantine directory (default: {DEFAULT_QUARANTINE})"
    )
    group.add_argument(
        "-c", "--config", type=Path, help="use the quarantine of this configuration file"
    )


def _add_sample(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("sample", metavar="SHA256", help="SHA-256 of the sample or its start")


def _location(args: argparse.Namespace) -> CollectionConfig:
    if args.config is not None:
        return load_config(args.config).collection
    return CollectionConfig(directory=(args.directory or DEFAULT_QUARANTINE).absolute())


@contextmanager
def _open(args: argparse.Namespace) -> Iterator[tuple[CollectionConfig, SampleIndex, Quarantine]]:
    config = _location(args)
    index = SampleIndex(config.directory)
    index.open(create=False)
    try:
        yield config, index, Quarantine(config.directory)
    finally:
        index.close()


def command_list(args: argparse.Namespace) -> int:
    with _open(args) as (_, index, _quarantine):
        records = index.list_samples(
            limit=args.limit, verdict=args.verdict, file_type=args.type, source_ip=args.source_ip
        )
    if args.json:
        for record in records:
            _print_json(_record_data(record))
        return 0
    rows = [
        [
            record.sha256[:16],
            record.last_seen,
            str(record.size),
            record.file_type or "-",
            record.verdict or record.analysis,
            ",".join(record.report.families) if record.report is not None else "",
            str(record.deliveries),
        ]
        for record in records
    ]
    print_table(["SHA256", "LAST SEEN", "SIZE", "TYPE", "VERDICT", "FAMILIES", "SEEN"], rows)
    return 0


def command_show(args: argparse.Namespace) -> int:
    with _open(args) as (_, index, _quarantine):
        record = index.find(args.sample)
        sightings = index.sightings(record.sha256, limit=1_000 if args.json else MAX_LISTED)
        related = index.related(record.sha256, limit=1_000 if args.json else MAX_LISTED)
    if args.json:
        _print_json(
            {
                **_record_data(record),
                "sightings": [asdict(item) for item in sightings],
                "related": [asdict(item) for item in related],
            }
        )
        return 0
    _line("sha256", record.sha256)
    _line("size", f"{record.size} bytes")
    _line("stored", "yes" if record.stored else "no")
    _line("first seen", record.first_seen)
    _line("last seen", record.last_seen)
    _line("deliveries", str(record.deliveries))
    if record.report is not None:
        _print_report(record.report)
    else:
        _line("analysis", record.analysis)
    _section(
        "seen",
        (
            f"{item.seen_at}  {item.source_ip or '-'}  {item.instance}  "
            f"{item.filename or '-'}  session {item.session_id or '-'}"
            for item in sightings
        ),
        record.deliveries,
    )
    _section("related samples", (f"{item.sha256[:16]}  {item.reason}" for item in related))
    return 0


def command_export(args: argparse.Namespace) -> int:
    with _open(args) as (_, index, quarantine):
        sha256 = index.find(args.sample).sha256
        data = quarantine.read(sha256)
    try:
        # A new file that only its owner can read and nobody can execute.
        descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
    except FileExistsError:
        raise StorageError(f"{args.output} exists already") from None
    except OSError as exc:
        raise StorageError(f"cannot write {args.output}: {exc}") from exc
    print(f"wrote {len(data)} bytes to {args.output}; this file may be malicious, do not run it")
    return 0


def command_delete(args: argparse.Namespace) -> int:
    with _open(args) as (_, index, quarantine):
        # Every name is looked up first, so that a mistyped one deletes nothing.
        names = dict.fromkeys(index.find(name).sha256 for name in args.samples)
        for sha256 in names:
            quarantine.remove(sha256)
            index.delete(sha256)
            print(f"deleted {sha256}")
    return 0


def command_rescan(args: argparse.Namespace) -> int:
    with _open(args) as (config, index, quarantine):
        analyzer = _analyzer(config.analysis)
        names = index.outdated(analyzer.rules.id, everything=args.all)
        failed = 0

        async def rescan(sha256: str) -> None:
            nonlocal failed
            report = None
            try:
                data = quarantine.read(sha256)
                sightings = index.sightings(sha256, limit=1)
                name = (sightings[0].filename if sightings else None) or ""
                report = await analyzer.analyze(data, sha256, name)
            except AnalysisError as exc:
                index.set_analysis(sha256, "failed", analyzer.rules.id, None)
                print(f"{sha256[:16]}  {escape_control(str(exc))}")
                failed += 1
            except StorageError as exc:
                print(f"{sha256[:16]}  {escape_control(str(exc))}")
                failed += 1
            else:
                index.set_analysis(sha256, "completed", analyzer.rules.id, report)

        asyncio.run(_for_each(names, rescan))
    print(f"analysed {len(names) - failed} sample(s), {failed} failed")
    return 1 if failed else 0


def command_analyze(args: argparse.Namespace) -> int:
    settings = load_config(args.config).collection.analysis if args.config else AnalysisConfig()
    analyzer = _analyzer(settings, args.rules)
    contents = []
    for path in args.files:
        try:
            contents.append((path, path.read_bytes()))
        except OSError as exc:
            raise StorageError(f"cannot read {path}: {exc}") from exc

    async def analyze(path: Path, data: bytes) -> AnalysisReport:
        return await analyzer.analyze(data, hashlib.sha256(data).hexdigest(), path.name)

    failed = False
    for number, (path, data) in enumerate(contents):
        try:
            report = asyncio.run(analyze(path, data))
        except AnalysisError as exc:
            failed = True
            print(f"{escape_control(str(path))}: {escape_control(str(exc))}")
            continue
        if args.json:
            _print_json({"file": str(path), "report": report.model_dump(mode="json")})
            continue
        if number:
            print()
        _line("file", str(path))
        _line("sha256", report.sha256)
        _line("size", f"{report.size} bytes")
        _print_report(report)
    return 1 if failed else 0


def _analyzer(settings: AnalysisConfig, rules: Iterable[Path] = ()) -> SampleAnalyzer:
    limits = AnalysisLimits(settings.timeout_seconds, settings.memory_mb * 1024 * 1024)
    return SampleAnalyzer(compile_rules((*settings.rules, *rules)), limits)


async def _for_each(names: Iterable[str], action: Callable[[str], Any]) -> None:
    """Run ``action`` for all names, a few at a time."""
    remaining = iter(names)

    async def work() -> None:
        for name in remaining:
            await action(name)

    async with asyncio.TaskGroup() as group:
        for _ in range(min(MAX_ANALYSES, os.cpu_count() or 1)):
            group.create_task(work())


# Output. Everything here may come from an attacker, so control characters are escaped.


def _print_json(data: dict[str, Any]) -> None:
    print(json.dumps(data, ensure_ascii=True, separators=(",", ":")))


def _record_data(record: SampleRecord) -> dict[str, Any]:
    report = record.report.model_dump(mode="json") if record.report is not None else None
    return {**vars(record), "report": report}


def _line(name: str, value: str) -> None:
    print(f"{name + ':':<13}{escape_control(value)}")


def _section(title: str, lines: Iterable[str], total: int | None = None) -> None:
    items = list(lines)
    if not items:
        return
    print(f"\n{title}:")
    for item in items[:MAX_LISTED]:
        print(f"  {escape_control(item).rstrip()}")
    count = max(len(items), total or 0)
    if count > MAX_LISTED:
        print(f"  and {count - MAX_LISTED} more")


def _print_report(report: AnalysisReport) -> None:
    _line("sha1", report.sha1)
    _line("md5", report.md5)
    _line("type", f"{report.description} ({report.mime_type})")
    _line("entropy", f"{report.entropy:.2f} bits per byte")
    _line("verdict", f"{report.verdict} (score {report.score})")
    if report.families:
        _line("families", ", ".join(report.families))
    if report.categories:
        _line("categories", ", ".join(report.categories))

    def place(member: str | None) -> str:
        return f" in {member}" if member else ""

    _section(
        "rules",
        (
            f"{item.severity:<7}{item.rule} ({item.namespace}){place(item.member)}: "
            f"{item.description}"
            for item in report.rules
        ),
    )
    _section(
        "findings",
        (
            f"{item.severity:<7}{item.id}{place(item.member)}: {item.description}"
            for item in report.findings
        ),
    )
    _section(
        "indicators",
        (f"{item.type:<17}{item.value}{place(item.member)}" for item in report.indicators),
    )
    _section(
        "files inside",
        (f"{item.sha256[:16]}  {item.path}: {item.description}" for item in report.members),
    )
    _section("notes", report.notes)
