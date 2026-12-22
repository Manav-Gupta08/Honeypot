"""Commands that change the root directory or namespaces, and Alpine's package manager.

Attackers use the first group to leave a container for the machine that runs it. In
a simulated container they reach its simulated host, if the container has the
privileges that would allow it.
"""

import posixpath

from honeypot.deception.shell.commands.base import command, split_options
from honeypot.deception.shell.shell import Invocation
from honeypot.deception.system.filesystem import FilesystemError, VirtualFilesystem

_SHELLS = frozenset({"sh", "bash", "ash", "dash", "zsh"})
_NSENTER_VALUES = frozenset({"--target", "--setuid", "--setgid", "-t", "-S", "-G"})
_NSENTER_LONG = {"--mount": "m", "--all": "a", "--target": "t"}


def _run(invocation: Invocation, filesystem: VirtualFilesystem, args: list[str]) -> int:
    """Run ``args``, or an interactive shell, with ``filesystem`` as the root."""
    shell = invocation.shell
    alone = all(arg.startswith("-") and "c" not in arg for arg in args[1:])
    if not args or (posixpath.basename(args[0]) in _SHELLS and alone):
        # The new shell reads the lines that follow.
        if not invocation.piped_input:
            shell.switch_root(filesystem)
            return 0
        args = args or ["sh"]
    invocation.args = args
    return shell.run_in_root(filesystem, invocation)


@command("chroot")
def chroot(invocation: Invocation) -> int:
    shell = invocation.shell
    args = invocation.args[1:]
    while args and args[0].startswith("--"):
        args = args[1:]
    if not args:
        if shell.ash:
            invocation.err("BusyBox v1.36.1 multi-call binary.\n\n")
            invocation.err("Usage: chroot NEWROOT [PROG ARGS]\n\nRun PROG with root directory")
            invocation.err(" set to NEWROOT\n")
            return 1
        invocation.err("chroot: missing operand\nTry 'chroot --help' for more information.\n")
        return 125
    target = args[0]
    prefix = "can't" if shell.ash else "cannot"
    shown = target if shell.ash else f"'{target}'"
    if not shell.is_root:
        return invocation.fail(
            f"{prefix} change root directory to {shown}: Operation not permitted", 125
        )
    try:
        filesystem = shell.fs.rooted(target, shell.cwd)
    except FilesystemError as error:
        return invocation.fail(
            f"{prefix} change root directory to {shown}: {error.message}", 1 if shell.ash else 125
        )
    return _run(invocation, filesystem, args[1:])


@command("nsenter")
def nsenter(invocation: Invocation) -> int:
    shell = invocation.shell
    args = invocation.args[1:]
    letters: set[str] = set()
    target = ""
    while args and args[0].startswith("-"):
        option = args.pop(0)
        if option == "--":
            break
        name, _, value = option.partition("=")
        if name in _NSENTER_VALUES and not value and args:
            value = args.pop(0)
        if name.startswith("--"):
            letters.add(_NSENTER_LONG.get(name, ""))
            if name == "--target":
                target = value
        elif name in _NSENTER_VALUES:
            target = value if name == "-t" else target
        else:
            flags, _, attached = name[1:].partition("t")
            letters.update(flags)
            if attached or name.endswith("t"):
                target = attached or (args.pop(0) if args else "")
    if not target.isdigit():
        return invocation.fail("no target PID specified for --target")
    if not shell.is_root:
        return invocation.fail("cannot open /proc/1/ns/ipc: Permission denied")
    if target != "1":
        return invocation.fail(f"cannot open /proc/{target}/ns/ipc: No such file or directory")
    host = shell.host
    if host is not None and not host.reachable:
        return invocation.fail("reassociate to namespace 'ns/ipc' failed: Operation not permitted")
    if host is None or not host.shows_processes or not letters & {"m", "a"}:
        # Process 1 shares its files with the shell.
        return _run(invocation, shell.fs, args)
    return _run(invocation, host.filesystem, args)


@command("unshare")
def unshare(invocation: Invocation) -> int:
    """New namespaces look the same to what runs in them, so the command just runs."""
    args = invocation.args[1:]
    while args and args[0].startswith("-"):
        if args.pop(0) == "--":
            break
    return _run(invocation, invocation.shell.fs, args)


@command("fdisk")
def fdisk(invocation: Invocation) -> int:
    shell = invocation.shell
    options, _ = split_options(invocation.args[1:])
    profile = shell.profile
    if shell.host is not None:
        if not shell.host.reachable:
            return 0  # An unprivileged container has no disks to list.
        profile = shell.host.profile
    if "l" not in options or not shell.is_root:
        invocation.err("Usage: fdisk [options] <disk>\n")
        return 1
    storage = profile.definition.storage
    disk = storage.device.rstrip("0123456789")
    sectors = storage.size_kb * 2
    end = sectors + 2047
    invocation.out(
        f"Disk {disk}: {storage.size_kb / 1024 / 1024:.0f} GiB, {(end + 1) * 512} bytes, "
        f"{end + 1} sectors\nUnits: sectors of 1 * 512 = 512 bytes\n"
        "Sector size (logical/physical): 512 bytes / 512 bytes\n"
        "I/O size (minimum/optimal): 512 bytes / 512 bytes\n"
        "Disklabel type: dos\n\n"
        f"Device     Boot Start      End  Sectors Size Id Type\n"
        f"{storage.device} *     2048 {end:>8} {sectors:>8} "
        f"{storage.size_kb / 1024 / 1024:>3.0f}G 83 Linux\n"
    )
    return 0


@command("apk")
def apk(invocation: Invocation) -> int:
    """Alpine's package manager, failing as it does without outbound access."""
    args = [arg for arg in invocation.args[1:] if not arg.startswith("-")]
    action, packages = (args[0], args[1:]) if args else ("", [])
    if action not in ("add", "update", "upgrade", "del"):
        invocation.out(
            "apk-tools 2.14.0, compiled for x86_64.\n\n"
            "usage: apk [<OPTIONS>...] COMMAND [<ARGUMENTS>...]\n"
        )
        return 1 if not args else 0
    invocation.tag("command:download")
    if action == "del":
        invocation.out("OK: 7 MiB in 15 packages\n")
        return 0
    release = invocation.shell.profile.definition.os_release.get("VERSION_ID", "3.19.0")
    branch = ".".join(release.split(".")[:2])
    for repository in ("main", "community"):
        url = f"https://dl-cdn.alpinelinux.org/alpine/v{branch}/{repository}"
        invocation.out(f"fetch {url}/x86_64/APKINDEX.tar.gz\n")
        invocation.err(f"WARNING: updating and opening {url}: temporary error (try again later)\n")
    if action != "add" or not packages:
        invocation.out("4 unavailable, 0 stale; 15 distinct packages available\n")
        return 2
    invocation.err("ERROR: unable to select packages:\n")
    for package in packages[:20]:
        invocation.err(f"  {package} (no such package):\n    required by: world[{package}]\n")
    return min(len(packages), 99)
