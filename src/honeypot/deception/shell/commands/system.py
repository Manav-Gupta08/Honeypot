"""Commands that describe or change the simulated system."""

import ipaddress
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress

from honeypot.deception.shell.commands.base import (
    command,
    parse_int,
    read_input,
    split_options,
)
from honeypot.deception.shell.shell import (
    MAX_DEPTH,
    ExitShell,
    Invocation,
    PromptHandler,
    Shell,
    decode,
    encode,
)
from honeypot.deception.system.filesystem import FilesystemError

_SERVICES = {
    "ssh": "OpenBSD Secure Shell server",
    "sshd": "OpenBSD Secure Shell server",
    "nginx": "A high performance web server and a reverse proxy server",
    "cron": "Regular background program processing daemon",
    "rsyslog": "System Logging Service",
    "systemd-resolved": "Network Name Resolution",
    "systemd-networkd": "Network Service",
    "systemd-timesyncd": "Network Time Synchronization",
    "systemd-journald": "Journal Service",
    "systemd-logind": "Login Service",
    "dbus": "D-Bus System Message Bus",
    "ufw": "Uncomplicated firewall",
}


@contextmanager
def _as_root(shell: Shell) -> Iterator[None]:
    """Let a setuid-style helper such as passwd or crontab write protected files."""
    uid = shell.fs.uid
    shell.fs.uid = 0
    try:
        yield
    finally:
        shell.fs.uid = uid


def _passwd_entries(shell: Shell) -> list[list[str]]:
    with _as_root(shell):
        try:
            text = decode(shell.fs.read("/etc/passwd"))
        except FilesystemError:
            return []
    return [line.split(":") for line in text.splitlines() if line.count(":") == 6]


def _group_entries(shell: Shell) -> list[list[str]]:
    with _as_root(shell):
        try:
            text = decode(shell.fs.read("/etc/group"))
        except FilesystemError:
            return []
    return [line.split(":") for line in text.splitlines() if line.count(":") == 3]


def _now(shell: Shell) -> float:
    return shell.now()


def _clock(shell: Shell) -> str:
    return time.strftime("%H:%M:%S", time.gmtime(_now(shell)))


def _uptime_text(shell: Shell) -> str:
    seconds = int(_now(shell) - shell.profile.boot_time)
    days, rest = divmod(seconds, 86_400)
    hours, minutes = divmod(rest // 60, 60)
    parts = []
    if days:
        parts.append(f"{days} day{'s' if days != 1 else ''}")
    parts.append(f"{hours:2d}:{minutes:02d}" if hours else f"{minutes} min")
    return ", ".join(parts)


def _load(shell: Shell) -> str:
    load = shell.random.uniform(0.0, 0.12)
    return f"{load:.2f}, {load * 0.8:.2f}, {load * 0.5:.2f}"


# Identity


@command("whoami")
def whoami(invocation: Invocation) -> int:
    invocation.out(invocation.shell.username + "\n")
    return 0


@command("id")
def id_(invocation: Invocation) -> int:
    shell = invocation.shell
    options, operands = split_options(invocation.args[1:])
    name = operands[0] if operands else shell.username
    entry = next((e for e in _passwd_entries(shell) if e[0] == name), None)
    if entry is None:
        return invocation.fail(f"'{name}': no such user")
    uid, gid = int(entry[2]), int(entry[3])
    groups = [(int(g[2]), g[0]) for g in _group_entries(shell) if name in g[3].split(",")]
    group_names = {int(g[2]): g[0] for g in _group_entries(shell)}
    primary = group_names.get(gid, str(gid))
    if "u" in options:
        invocation.out((name if "n" in options else str(uid)) + "\n")
        return 0
    if "g" in options and "G" not in options:
        invocation.out((primary if "n" in options else str(gid)) + "\n")
        return 0
    all_groups = [(gid, primary), *[group for group in groups if group[0] != gid]]
    if "G" in options:
        values = (
            [name for _, name in all_groups] if "n" in options else [str(g) for g, _ in all_groups]
        )
        invocation.out(" ".join(values) + "\n")
        return 0
    listed = ",".join(f"{number}({label})" for number, label in all_groups)
    invocation.out(f"uid={uid}({name}) gid={gid}({primary}) groups={listed}\n")
    return 0


@command("groups")
def groups(invocation: Invocation) -> int:
    shell = invocation.shell
    name = invocation.args[1] if len(invocation.args) > 1 else shell.username
    entry = next((e for e in _passwd_entries(shell) if e[0] == name), None)
    if entry is None:
        return invocation.fail(f"'{name}': no such user")
    names = {int(g[2]): g[0] for g in _group_entries(shell)}
    primary = names.get(int(entry[3]), entry[3])
    others = [g[0] for g in _group_entries(shell) if name in g[3].split(",") and g[0] != primary]
    prefix = f"{name} : " if len(invocation.args) > 1 else ""
    invocation.out(prefix + " ".join([primary, *others]) + "\n")
    return 0


# Host information


@command("uname")
def uname(invocation: Invocation) -> int:
    shell = invocation.shell
    kernel = shell.profile.definition.kernel
    options, _ = split_options(invocation.args[1:])
    values = {
        "s": kernel.name,
        "n": shell.profile.hostname,
        "r": kernel.release,
        "v": shell.profile.kernel_version(),
        "m": kernel.machine,
        "p": kernel.machine,
        "i": kernel.machine,
        "o": "GNU/Linux",
    }
    long_names = {
        "--kernel-name": "s",
        "--nodename": "n",
        "--kernel-release": "r",
        "--kernel-version": "v",
        "--machine": "m",
        "--processor": "p",
        "--hardware-platform": "i",
        "--operating-system": "o",
    }
    chosen = {long_names[name] for name in options if name in long_names}
    chosen |= {letter for letter in options if letter in values}
    if "a" in options or "--all" in options:
        chosen = set(values)
        if shell.ash:
            # BusyBox leaves out the processor and hardware platform it cannot name.
            chosen -= {"p", "i"}
    order = "snrvmpio"
    selected = [values[letter] for letter in order if letter in chosen] or [values["s"]]
    invocation.out(" ".join(selected) + "\n")
    return 0


@command("arch")
def arch(invocation: Invocation) -> int:
    invocation.out(invocation.shell.profile.definition.kernel.machine + "\n")
    return 0


@command("hostname")
def hostname(invocation: Invocation) -> int:
    shell = invocation.shell
    options, operands = split_options(invocation.args[1:])
    network = shell.profile.definition.network
    if "I" in options:
        invocation.out(f"{network.address} \n")
    elif "i" in options:
        invocation.out("127.0.1.1\n")
    elif operands:
        if not shell.is_root:
            return invocation.fail("you must be root to change the host name")
    else:
        invocation.out(shell.profile.hostname + "\n")
    return 0


@command("hostnamectl")
def hostnamectl(invocation: Invocation) -> int:
    shell = invocation.shell
    definition = shell.profile.definition
    machine_id = shell.profile.machine_id
    invocation.out(
        f"   Static hostname: {definition.hostname}\n"
        f"         Icon name: computer-vm\n"
        f"           Chassis: vm\n"
        f"        Machine ID: {machine_id}\n"
        f"           Boot ID: {machine_id[::-1]}\n"
        f"    Virtualization: xen\n"
        f"  Operating System: {shell.profile.os_name()}\n"
        f"            Kernel: {definition.kernel.name} {definition.kernel.release}\n"
        f"      Architecture: x86-64\n"
    )
    return 0


@command("lsb_release")
def lsb_release(invocation: Invocation) -> int:
    release = invocation.shell.profile.definition.os_release
    options, _ = split_options(invocation.args[1:])
    invocation.err("No LSB modules are available.\n")
    rows = {
        "i": ("Distributor ID", release.get("NAME", "Linux")),
        "d": ("Description", release.get("PRETTY_NAME", "Linux")),
        "r": ("Release", release.get("VERSION_ID", "")),
        "c": ("Codename", release.get("VERSION_CODENAME", "")),
    }
    letters = (
        "idrc" if "a" in options or not options else "".join(x for x in "idrc" if x in options)
    )
    for letter in letters:
        label, value = rows[letter]
        invocation.out(value + "\n" if "s" in options else f"{label}:\t{value}\n")
    return 0


@command("uptime")
def uptime(invocation: Invocation) -> int:
    shell = invocation.shell
    options, _ = split_options(invocation.args[1:])
    if "p" in options:
        invocation.out(f"up {_uptime_text(shell)}\n")
        return 0
    invocation.out(
        f" {_clock(shell)} up {_uptime_text(shell)},  1 user,  load average: {_load(shell)}\n"
    )
    return 0


def _login_line(shell: Shell) -> tuple[str, str]:
    login = time.strftime("%H:%M", time.gmtime(shell.started))
    return login, shell.client_address or "-"


@command("w")
def w(invocation: Invocation) -> int:
    shell = invocation.shell
    login, source = _login_line(shell)
    invocation.out(
        f" {_clock(shell)} up {_uptime_text(shell)},  1 user,  load average: {_load(shell)}\n"
        "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
        f"{shell.username:<8} {shell.tty or '-':<8} {source:<16} {login}    0.00s  0.03s  "
        "0.00s w\n"
    )
    return 0


@command("who", "users")
def who(invocation: Invocation) -> int:
    shell = invocation.shell
    if invocation.name == "users":
        invocation.out(shell.username + "\n")
        return 0
    stamp = time.strftime("%Y-%m-%d %H:%M", time.gmtime(shell.started))
    source = f" ({shell.client_address})" if shell.client_address else ""
    invocation.out(f"{shell.username:<8} {shell.tty or 'pts/0':<12} {stamp}{source}\n")
    return 0


@command("last")
def last(invocation: Invocation) -> int:
    shell = invocation.shell
    source = shell.client_address or shell.profile.definition.network.gateway
    start = time.strftime("%a %b %e %H:%M", time.gmtime(shell.started))
    boot = time.strftime("%a %b %e %H:%M", time.gmtime(shell.profile.boot_time))
    first = time.strftime("%a %b %e %H:%M:%S %Y", time.gmtime(shell.profile.boot_time))
    release = shell.profile.definition.kernel.release
    invocation.out(
        f"{shell.username:<8} pts/0        {source:<16} {start}   still logged in\n"
        f"reboot   system boot  {release:<16} {boot}   still running\n"
        f"\nwtmp begins {first}\n"
    )
    return 0


@command("getent")
def getent(invocation: Invocation) -> int:
    shell = invocation.shell
    if len(invocation.args) < 2:
        invocation.err("Usage: getent [OPTION...] database [key ...]\n")
        return 1
    database, keys = invocation.args[1], invocation.args[2:]
    if database == "passwd":
        entries = _passwd_entries(shell)
    elif database == "group":
        entries = _group_entries(shell)
    elif database == "hosts":
        invocation.out(f"127.0.0.1       localhost\n127.0.1.1       {shell.profile.hostname}\n")
        return 0
    else:
        invocation.err(f"Unknown database: {database}\n")
        return 1
    found = 0
    for entry in entries:
        if not keys or entry[0] in keys or entry[2] in keys:
            invocation.out(":".join(entry) + "\n")
            found += 1
    return 0 if found or not keys else 2


# Processes


def _process_rows(shell: Shell) -> list[tuple[int, str, str, str, int]]:
    """Return (pid, user, tty, command, rss) for every process including the session."""
    rows = [(p.pid, p.user, p.tty, p.command, p.memory_kb) for p in shell.profile.processes]
    if shell.ash:
        rows.append((shell.pid, shell.username, shell.tty or "?", "sh", 1492))
        return rows
    sshd = shell.pid - 13
    rows.append((sshd, "root", "?", f"sshd: {shell.username}@{shell.tty or 'notty'}", 7900))
    rows.append((shell.pid, shell.username, shell.tty or "?", "-bash", 5100))
    return rows


@command("ps")
def ps(invocation: Invocation) -> int:
    shell = invocation.shell
    args = invocation.args[1:]
    letters = set("".join(arg.lstrip("-") for arg in args))
    bsd = any(not arg.startswith("-") for arg in args) or "-aux" in args
    own_pid = shell.new_pid()
    tty = shell.tty or "?"
    rows = _process_rows(shell)
    rows.append(
        (own_pid, shell.username, tty, " ".join(["ps", *args]), 1488 if shell.ash else 3400)
    )
    if shell.ash:
        invocation.out("  PID USER       VSZ STAT COMMAND\n")
        for pid, user, _, cmd, size in rows:
            state = "SW" if cmd.startswith("[") else ("R" if pid == own_pid else "S")
            invocation.out(f"{pid:>5} {user[:8]:<8} {size:>5} {state:<4} {cmd}\n")
        return 0
    started = time.strftime("%b%d", time.gmtime(shell.profile.boot_time))
    if bsd and letters & {"a", "x"}:
        total = shell.profile.definition.memory_kb
        invocation.out(
            "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
        )
        for pid, user, process_tty, cmd, rss in rows:
            memory = rss * 100 / total if total else 0.0
            state = "I<" if cmd.startswith("[") else "Ss"
            invocation.out(
                f"{user[:8]:<8} {pid:>7}  0.0 {memory:4.1f} {rss * 3:>6} {rss:>5} "
                f"{process_tty:<8} {state:<4} {started}   0:00 {cmd}\n"
            )
        return 0
    if letters & {"e", "A"}:
        if letters & {"f", "F"}:
            invocation.out("UID          PID    PPID  C STIME TTY          TIME CMD\n")
            for pid, user, process_tty, cmd, _ in rows:
                parent = 0 if pid <= 2 else (2 if cmd.startswith("[") else 1)
                invocation.out(
                    f"{user[:8]:<8} {pid:>7} {parent:>7}  0 {started} {process_tty:<8} "
                    f"00:00:00 {cmd}\n"
                )
            return 0
        invocation.out("    PID TTY          TIME CMD\n")
        for pid, _, process_tty, cmd, _ in rows:
            name = cmd.split()[0].rsplit("/", 1)[-1].strip("[]:") if cmd else ""
            invocation.out(f"{pid:>7} {process_tty:<8} 00:00:00 {name.lstrip('-')}\n")
        return 0
    invocation.out("    PID TTY          TIME CMD\n")
    invocation.out(f"{shell.pid:>7} {tty:<8} 00:00:00 bash\n")
    invocation.out(f"{own_pid:>7} {tty:<8} 00:00:00 ps\n")
    return 0


def _busybox_top(invocation: Invocation) -> int:
    shell = invocation.shell
    total = shell.profile.definition.memory_kb
    rows = _process_rows(shell)
    free, cached, buffers = int(total * 0.31), int(total * 0.38), int(total * 0.02)
    invocation.out(
        f"Mem: {total - free}K used, {free}K free, 368K shrd, {buffers}K buff, {cached}K cached\n"
        "CPU:   0% usr   0% sys   0% nic 100% idle   0% io   0% irq   0% sirq\n"
        f"Load average: {_load(shell).replace(',', '')} 1/{len(rows)} {rows[-1][0]}\n"
        "  PID  PPID USER     STAT   VSZ %VSZ %CPU COMMAND\n"
    )
    for pid, user, _, cmd, size in rows[:20]:
        state = "SW" if cmd.startswith("[") else "S"
        parent = 0 if pid <= 2 else 2 if cmd.startswith("[") else 1
        invocation.out(
            f"{pid:>5} {parent:>5} {user[:8]:<8} {state:<4} {size:>5} {size * 100 // total:>3}% "
            f"  0% {cmd}\n"
        )
    return 0


@command("top", "htop")
def top(invocation: Invocation) -> int:
    shell = invocation.shell
    if shell.ash:
        return _busybox_top(invocation)
    total = shell.profile.definition.memory_kb
    rows = _process_rows(shell)
    free = int(total * 0.31)
    cached = int(total * 0.4)
    invocation.out(
        f"top - {_clock(shell)} up {_uptime_text(shell)},  1 user,  load average: {_load(shell)}\n"
        f"Tasks: {len(rows):3d} total,   1 running, {len(rows) - 1:3d} sleeping,   0 stopped,   "
        "0 zombie\n"
        "%Cpu(s):  0.3 us,  0.2 sy,  0.0 ni, 99.5 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st\n"
        f"MiB Mem : {total / 1024:7.1f} total, {free / 1024:7.1f} free, "
        f"{(total - free - cached) / 1024:7.1f} used, {cached / 1024:7.1f} buff/cache\n"
        f"MiB Swap: {0:7.1f} total, {0:7.1f} free, {0:7.1f} used. "
        f"{(free + cached) / 1024:7.1f} avail Mem\n\n"
        "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n"
    )
    for pid, user, _, cmd, rss in rows[:20]:
        name = cmd.split()[0].rsplit("/", 1)[-1].strip("[]")
        invocation.out(
            f"{pid:>7} {user[:8]:<8}  20   0 {rss * 3:>7} {rss:>6} {rss // 2:>6} S   0.0 "
            f"{rss * 100 / total:5.1f}   0:00.12 {name}\n"
        )
    return 0


def _matching_processes(shell: Shell, pattern: str, full: bool) -> list[int]:
    result = []
    for pid, _, _, cmd, _ in _process_rows(shell):
        name = cmd.split()[0].rsplit("/", 1)[-1].strip("[]:")
        if pattern and pattern in (cmd if full else name):
            result.append(pid)
    return result


@command("pgrep", "pkill", "killall")
def pgrep(invocation: Invocation) -> int:
    shell = invocation.shell
    options, operands = split_options(invocation.args[1:], "usUgP")
    patterns = [operand for operand in operands if not operand.isdigit()]
    status = 0
    for pattern in patterns or [""]:
        pids = _matching_processes(shell, pattern, "f" in options)
        if not pids:
            if invocation.name == "killall":
                invocation.err(f"{pattern}: no process found\n")
            status = 1
            continue
        if invocation.name == "pgrep":
            invocation.out("".join(f"{pid}\n" for pid in pids))
        elif not shell.is_root:
            status = 1
    return status


# Resources


def _busybox_free(invocation: Invocation) -> int:
    definition = invocation.shell.profile.definition
    total, swap = definition.memory_kb, definition.swap_kb
    free_kb, cache = int(total * 0.31), int(total * 0.40)
    shared, available = 368, int(total * 0.74)
    row = "{:<7}" + "{:>12}" * 3
    invocation.out(
        "              total        used        free      shared  buff/cache   available\n"
        + row.format("Mem:", total, total - free_kb - cache, free_kb)
        + f"{shared:>12}{cache:>12}{available:>12}\n"
        + row.format("Swap:", swap, 0, swap)
        + "\n"
    )
    return 0


@command("free")
def free(invocation: Invocation) -> int:
    shell = invocation.shell
    if shell.ash:
        return _busybox_free(invocation)
    options, _ = split_options(invocation.args[1:])
    total = shell.profile.definition.memory_kb
    swap = shell.profile.definition.swap_kb
    free_kb = int(total * 0.31)
    cache = int(total * 0.49)
    used = total - free_kb - cache
    shared = 1020
    available = int(total * 0.74)

    def show(value: int) -> str:
        if "h" in options:
            if value >= 1024 * 1024:
                return f"{value / 1024 / 1024:.1f}Gi"
            return f"{value / 1024:.0f}Mi" if value else "0B"
        if "m" in options:
            return str(value // 1024)
        if "g" in options:
            return str(value // 1024 // 1024)
        return str(value)

    invocation.out(
        "              total        used        free      shared  buff/cache   available\n"
        f"Mem:    {show(total):>11} {show(used):>11} {show(free_kb):>11} {show(shared):>11} "
        f"{show(cache):>11} {show(available):>11}\n"
        f"Swap:   {show(swap):>11} {show(0):>11} {show(swap):>11}\n"
    )
    return 0


def _mounts(shell: Shell) -> list[list[str]]:
    """Rows of ``/proc/mounts``: device, directory, type, options and two numbers."""
    lines = shell.fs.read("/proc/mounts").decode(errors="replace").splitlines()
    return [fields for fields in map(str.split, lines) if len(fields) >= 4]


def _busybox_df(invocation: Invocation) -> int:
    definition = invocation.shell.profile.definition
    options, _ = split_options(invocation.args[1:])
    storage = definition.storage
    rows = [(storage.device, storage.size_kb, storage.used_kb, "/")]
    for device, directory, kind, *_ in _mounts(invocation.shell):
        if kind == "tmpfs":
            rows.append((device, definition.memory_kb // 2, 68, directory))
    human = "h" in options

    def size(kb: int) -> str:
        if not human:
            return str(kb)
        return f"{kb / 1024:.1f}M" if kb >= 1024 else f"{kb / 1:.1f}K" if kb else "0"

    heading = "     Size" if human else "1K-blocks"
    invocation.out(f"Filesystem           {heading}      Used Available Use% Mounted on\n")
    for device, total, used, directory in rows:
        invocation.out(
            f"{device:<20}{size(total):>10}{size(used):>10}{size(total - used):>10}"
            f"{-(-used * 100 // total):>4}% {directory}\n"
        )
    return 0


@command("df")
def df(invocation: Invocation) -> int:
    shell = invocation.shell
    if shell.ash:
        return _busybox_df(invocation)
    options, _ = split_options(invocation.args[1:])
    storage = shell.profile.definition.storage
    memory = shell.profile.definition.memory_kb
    rows = [
        ("udev", memory // 2 - 4000, 0, "/dev"),
        ("tmpfs", memory // 10, 1020, "/run"),
        (storage.device, storage.size_kb, storage.used_kb, "/"),
        ("tmpfs", memory // 2, 0, "/dev/shm"),
        ("tmpfs", 5120, 0, "/run/lock"),
    ]
    human = "h" in options

    def size(kb: int) -> str:
        if not human:
            return str(kb)
        if kb == 0:
            return "0"
        for unit, scale in (("G", 1024 * 1024), ("M", 1024), ("K", 1)):
            if kb >= scale:
                value = kb / scale
                return f"{value:.1f}{unit}" if value < 10 else f"{value:.0f}{unit}"
        return f"{kb}K"

    header = "Size  Used Avail" if human else "1K-blocks    Used Available"
    invocation.out(f"Filesystem     {header} Use% Mounted on\n")
    for name, total, used, mount in rows:
        available = total - used
        percent = f"{-(-used * 100 // total) if total else 0}%"
        if human:
            invocation.out(
                f"{name:<15}{size(total):>5} {size(used):>5} {size(available):>5} {percent:>4} "
                f"{mount}\n"
            )
        else:
            invocation.out(f"{name:<15}{total:>9} {used:>7} {available:>9} {percent:>4} {mount}\n")
    return 0


@command("nproc")
def nproc(invocation: Invocation) -> int:
    invocation.out(f"{invocation.shell.profile.definition.cpu.cores}\n")
    return 0


@command("lscpu")
def lscpu(invocation: Invocation) -> int:
    cpu = invocation.shell.profile.definition.cpu
    machine = invocation.shell.profile.definition.kernel.machine
    rows = [
        ("Architecture", machine),
        ("CPU op-mode(s)", "32-bit, 64-bit"),
        ("Byte Order", "Little Endian"),
        ("Address sizes", "46 bits physical, 48 bits virtual"),
        ("CPU(s)", str(cpu.cores)),
        ("On-line CPU(s) list", f"0-{cpu.cores - 1}" if cpu.cores > 1 else "0"),
        ("Thread(s) per core", "1"),
        ("Core(s) per socket", str(cpu.cores)),
        ("Socket(s)", "1"),
        ("NUMA node(s)", "1"),
        ("Vendor ID", cpu.vendor),
        ("CPU family", str(cpu.family)),
        ("Model", str(cpu.model)),
        ("Model name", cpu.model_name),
        ("Stepping", str(cpu.stepping)),
        ("CPU MHz", f"{cpu.mhz:.3f}"),
        ("BogoMIPS", f"{cpu.mhz * 2:.2f}"),
        ("Hypervisor vendor", "Xen"),
        ("Virtualization type", "full"),
        ("L1d cache", f"{32 * cpu.cores} KiB"),
        ("L1i cache", f"{32 * cpu.cores} KiB"),
        ("L2 cache", f"{256 * cpu.cores} KiB"),
        ("L3 cache", f"{cpu.cache_kb // 1024} MiB"),
        ("NUMA node0 CPU(s)", f"0-{cpu.cores - 1}" if cpu.cores > 1 else "0"),
        ("Flags", cpu.flags),
    ]
    invocation.out("".join(f"{label + ':':<33}{value}\n" for label, value in rows))
    return 0


@command("ip")
def ip(invocation: Invocation) -> int:
    shell = invocation.shell
    network = shell.profile.definition.network
    args = [arg for arg in invocation.args[1:] if not arg.startswith("-")]
    obj = args[0] if args else ""
    interface = ipaddress.ip_interface(f"{network.address}/{network.prefix}")
    broadcast = interface.network.broadcast_address
    if not obj:
        invocation.err(
            "Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n"
            "where  OBJECT := { link | address | addrlabel | route | rule | neigh | ntable |\n"
            "                   tunnel | tuntap | maddress | mroute | mrule | monitor | xfrm |\n"
            "                   netns | l2tp | fou | macsec | tcp_metrics | token | netconf }\n"
        )
        return 255
    if "route".startswith(obj) or obj == "r":
        invocation.out(
            f"default via {network.gateway} dev {network.interface} proto dhcp "
            f"src {network.address} metric 100\n"
            f"{interface.network} dev {network.interface} proto kernel scope link "
            f"src {network.address}\n"
        )
        return 0
    link_local = _link_local(network.mac)
    lo = (
        "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN "
        "mode DEFAULT group default qlen 1000\n"
        "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
    )
    eth = (
        f"2: {network.interface}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu {network.mtu} "
        "qdisc fq_codel state UP mode DEFAULT group default qlen 1000\n"
        f"    link/ether {network.mac} brd ff:ff:ff:ff:ff:ff\n"
    )
    if "link".startswith(obj) or obj == "l":
        invocation.out(lo + eth)
        return 0
    if "address".startswith(obj) or obj == "a":
        invocation.out(
            lo.replace("mode DEFAULT ", "") + "    inet 127.0.0.1/8 scope host lo\n"
            "       valid_lft forever preferred_lft forever\n"
            "    inet6 ::1/128 scope host \n"
            "       valid_lft forever preferred_lft forever\n"
            + eth.replace("mode DEFAULT ", "")
            + f"    inet {network.address}/{network.prefix} brd {broadcast} scope global dynamic "
            f"{network.interface}\n"
            "       valid_lft 85912sec preferred_lft 85912sec\n"
            f"    inet6 {link_local}/64 scope link \n"
            "       valid_lft forever preferred_lft forever\n"
        )
        return 0
    invocation.err(f'Object "{obj}" is unknown, try "ip help".\n')
    return 255


def _link_local(mac: str) -> str:
    octets = [int(part, 16) for part in mac.split(":")]
    octets[0] ^= 0x02
    eui = [*octets[:3], 0xFF, 0xFE, *octets[3:]]
    groups = [f"{(eui[i] << 8) | eui[i + 1]:x}" for i in range(0, 8, 2)]
    return "fe80::" + ":".join(groups)


@command("ss")
def ss(invocation: Invocation) -> int:
    invocation.out(
        "Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process\n"
        "udp   UNCONN 0      0      127.0.0.53%lo:53         0.0.0.0:*\n"
        "tcp   LISTEN 0      4096   127.0.0.53%lo:53         0.0.0.0:*\n"
        "tcp   LISTEN 0      128          0.0.0.0:22         0.0.0.0:*\n"
        "tcp   LISTEN 0      511          0.0.0.0:80         0.0.0.0:*\n"
        "tcp   LISTEN 0      128             [::]:22            [::]:*\n"
        "tcp   LISTEN 0      511             [::]:80            [::]:*\n"
    )
    return 0


def _mount_device(invocation: Invocation, operands: list[str]) -> int:
    """Mount something. Only a privileged container can, and gets the disk of its host."""
    shell = invocation.shell
    host = shell.host
    if not shell.is_root:
        return invocation.fail("only root can do that", 1)
    target = operands[-1]
    if host is None or not shell.fs.is_dir(target, shell.cwd):
        return invocation.fail(f"{target}: mount point does not exist.", 32)
    invocation.tag("command:container-escape")
    if not host.reachable:
        if shell.ash:
            return invocation.fail("permission denied (are you root?)", 1)
        return invocation.fail(f"{target}: permission denied.", 32)
    device = host.profile.definition.storage.device
    if operands[0] != device:
        if operands[0].startswith("/dev/"):
            return invocation.fail(
                f"mounting {operands[0]} on {target} failed: No such file or directory", 255
            )
        return 0
    try:
        shell.fs.mount(host.filesystem.root, target, shell.cwd)
    except FilesystemError as error:
        return invocation.fail(f"mounting {device} on {target} failed: {error.message}", 255)
    return 0


@command("mount")
def mount(invocation: Invocation) -> int:
    _, operands = split_options(invocation.args[1:], "toLU", long_with_value=("types", "options"))
    if operands:
        return _mount_device(invocation, operands)
    if invocation.shell.ash:
        for source, directory, kind, flags, *_ in _mounts(invocation.shell):
            invocation.out(f"{source} on {directory} type {kind} ({flags})\n")
        return 0
    device = invocation.shell.profile.definition.storage.device
    invocation.out(
        "sysfs on /sys type sysfs (rw,nosuid,nodev,noexec,relatime)\n"
        "proc on /proc type proc (rw,nosuid,nodev,noexec,relatime)\n"
        "udev on /dev type devtmpfs (rw,nosuid,noexec,relatime,mode=755)\n"
        "devpts on /dev/pts type devpts (rw,nosuid,noexec,relatime,gid=5,mode=620)\n"
        "tmpfs on /run type tmpfs (rw,nosuid,nodev,noexec,relatime,mode=755)\n"
        f"{device} on / type ext4 (rw,relatime,discard)\n"
        "tmpfs on /dev/shm type tmpfs (rw,nosuid,nodev)\n"
        "tmpfs on /run/lock type tmpfs (rw,nosuid,nodev,noexec,relatime,size=5120k)\n"
    )
    return 0


@command("lsblk")
def lsblk(invocation: Invocation) -> int:
    storage = invocation.shell.profile.definition.storage
    size = f"{storage.size_kb / 1024 / 1024:.0f}G"
    disk = storage.device.removeprefix("/dev/").rstrip("0123456789")
    part = storage.device.removeprefix("/dev/")
    invocation.out(
        "NAME    MAJ:MIN RM SIZE RO TYPE MOUNTPOINT\n"
        f"{disk:<7} 202:0    0  {size:>3}  0 disk \n"
        f"└─{part:<5} 202:1    0  {size:>3}  0 part /\n"
    )
    return 0


@command("dmesg")
def dmesg(invocation: Invocation) -> int:
    version = invocation.shell.profile.proc_version().strip()
    if invocation.shell.ash:
        definition = invocation.shell.profile.definition
        invocation.out(
            f"[    0.000000] {version}\n"
            f"[    0.000000] CPU0 revision is: 00019750 ({definition.cpu.model_name})\n"
            "[    0.000000] Kernel command line: console=ttyS0,115200 rootfstype=jffs2\n"
            f"[    0.000000] Memory: {definition.memory_kb}K/131072K available\n"
        )
        return 0
    invocation.out(
        f"[    0.000000] {version}\n"
        "[    0.000000] Command line: BOOT_IMAGE=/boot/vmlinuz root=LABEL=cloudimg-rootfs ro "
        "console=tty1 console=ttyS0\n"
        "[    0.000000] KERNEL supported cpus:\n"
        "[    0.000000]   Intel GenuineIntel\n"
        "[    0.000000]   AMD AuthenticAMD\n"
    )
    return 0


@command("env", "printenv")
def env(invocation: Invocation) -> int:
    shell = invocation.shell
    args = invocation.args[1:]
    if invocation.name == "printenv" and args:
        values = [shell.variables[name] for name in args if name in shell.exported]
        invocation.out("".join(value + "\n" for value in values))
        return 0 if len(values) == len(args) else 1
    while args and ("=" in args[0] or args[0].startswith("-")):
        args = args[1:]
    if args and invocation.depth < MAX_DEPTH:
        invocation.args = args
        return shell.dispatch(invocation)
    for name in sorted(shell.exported):
        if name in shell.variables:
            invocation.out(f"{name}={shell.variables[name]}\n")
    return 0


@command("date")
def date(invocation: Invocation) -> int:
    shell = invocation.shell
    moment = time.gmtime(_now(shell))
    template = next((arg[1:] for arg in invocation.args[1:] if arg.startswith("+")), None)
    if template is not None:
        try:
            invocation.out(time.strftime(template[:256], moment) + "\n")
        except ValueError:
            invocation.out(template + "\n")
        return 0
    if ("-s" in invocation.args or "--set" in invocation.args) and not shell.is_root:
        return invocation.fail("cannot set date: Operation not permitted")
    invocation.out(time.strftime("%a %b %e %H:%M:%S UTC %Y", moment) + "\n")
    return 0


@command("sleep")
def sleep(invocation: Invocation) -> int:
    if len(invocation.args) < 2:
        return invocation.fail("missing operand")
    return 0


@command("clear", "reset")
def clear(invocation: Invocation) -> int:
    invocation.out("\x1b[H\x1b[2J\x1b[3J")
    return 0


@command("tty")
def tty(invocation: Invocation) -> int:
    if invocation.shell.tty:
        invocation.out(f"/dev/{invocation.shell.tty}\n")
        return 0
    invocation.out("not a tty\n")
    return 1


@command("sync", "visudo", "vi", "vim", "nano", "screen", "tmux", "watch", "journalctl")
def no_output(invocation: Invocation) -> int:
    if invocation.name == "journalctl":
        invocation.out("-- No entries --\n")
    return 0


@command("sysctl")
def sysctl(invocation: Invocation) -> int:
    options, operands = split_options(invocation.args[1:])
    for operand in operands:
        key, has_value, value = operand.partition("=")
        if "w" in options or has_value:
            if not invocation.shell.is_root:
                return invocation.fail(f"permission denied on key '{key}'", 255)
            invocation.out(f"{key} = {value}\n")
        else:
            invocation.out(f"{key} = 0\n")
    return 0


# Scheduled tasks and accounts


def _crontab_path(shell: Shell, user: str) -> str:
    return f"/var/spool/cron/crontabs/{user}"


@command("crontab")
def crontab(invocation: Invocation) -> int:
    shell = invocation.shell
    options, operands = split_options(invocation.args[1:], "u")
    user = options.get("u", shell.username)
    path = _crontab_path(shell, user)
    with _as_root(shell):
        existing = shell.fs.read(path) if shell.fs.exists(path) else None
        if "l" in options:
            if existing is None:
                invocation.err(f"no crontab for {user}\n")
                return 1
            invocation.out(existing)
            return 0
        if "r" in options:
            if existing is None:
                invocation.err(f"no crontab for {user}\n")
                return 1
            shell.fs.remove(path)
            return 0
        if "e" in options:
            if existing is None:
                invocation.err(f"no crontab for {user} - using an empty one\n")
            invocation.err("No modification made\n")
            return 0
        source = operands[0] if operands else "-"
        try:
            with _as_original(shell):
                data = read_input(invocation, source)
        except FilesystemError as error:
            invocation.err(f"{source}: {error.message}\n")
            return 1
        shell.fs.write(path, data, mode=0o600)
    return 0


@contextmanager
def _as_original(shell: Shell) -> Iterator[None]:
    uid = shell.fs.uid
    shell.fs.uid = shell.account.uid
    try:
        yield
    finally:
        shell.fs.uid = uid


class _PasswordPrompt(PromptHandler):
    """Ask for a new password twice, as ``passwd`` does."""

    def __init__(self, user: str, *, then: str = "") -> None:
        super().__init__()
        self.user = user
        self.first: str | None = None
        self.prompt = "New password:"
        self.then = then
        self.tags = {"command:credential-change"}

    def start(self, invocation: Invocation) -> None:
        invocation.out(self.prompt + " ")
        invocation.shell.set_pending(self)

    def handle(self, shell: Shell, line: str) -> None:
        if self.first is None:
            self.first = line
            self.prompt = "Retype new password:"
            shell.respond("\n" + self.prompt + " ")
            shell.set_pending(self)
            return
        if line != self.first:
            shell.respond(
                "\nSorry, passwords do not match.\n"
                "passwd: Authentication token manipulation error\npasswd: password unchanged\n"
            )
            shell.status = 10
            return
        shell.respond("\npasswd: password updated successfully\n" + self.then)
        shell.status = 0


@command("passwd")
def passwd(invocation: Invocation) -> int:
    shell = invocation.shell
    options, operands = split_options(invocation.args[1:])
    user = operands[0] if operands else shell.username
    if user != shell.username and not shell.is_root:
        return invocation.fail("You may not view or modify password information for " + user + ".")
    if not any(entry[0] == user for entry in _passwd_entries(shell)):
        return invocation.fail(f"user '{user}' does not exist")
    if any(flag in options for flag in "ludSe"):
        invocation.out("passwd: password expiry information changed.\n")
        return 0
    if invocation.piped_input or "--stdin" in options:
        lines = invocation.text().split("\n")
        invocation.out("New password: Retype new password: ")
        if len(lines) >= 2 and lines[0] == lines[1]:
            invocation.out("passwd: password updated successfully\n")
            return 0
        invocation.out(
            "Sorry, passwords do not match.\n"
            "passwd: Authentication token manipulation error\npasswd: password unchanged\n"
        )
        return 10
    if not shell.interactive:
        invocation.out("New password: Retype new password: ")
        invocation.err("No password has been supplied.\n")
        return 10
    _PasswordPrompt(user).start(invocation)
    return 0


@command("chpasswd")
def chpasswd(invocation: Invocation) -> int:
    shell = invocation.shell
    if not shell.is_root:
        invocation.err("chpasswd: (user root) pam_chauthtok() failed, error:\n")
        invocation.err("Authentication token manipulation error\n")
        return 1
    known = {entry[0] for entry in _passwd_entries(shell)}
    status = 0
    for number, line in enumerate(invocation.text().splitlines(), 1):
        user, separator, _ = line.partition(":")
        if not separator:
            invocation.err(f"chpasswd: line {number}: missing new password\n")
            status = 1
        elif user not in known:
            invocation.err(f"chpasswd: line {number}: user '{user}' does not exist\n")
            status = 1
    return status


def _next_id(entries: list[list[str]]) -> int:
    used = {int(entry[2]) for entry in entries if entry[2].isdigit()}
    candidate = 1000
    while candidate in used:
        candidate += 1
    return candidate


@command("useradd", "adduser")
def useradd(invocation: Invocation) -> int:
    shell = invocation.shell
    options, operands = split_options(
        invocation.args[1:],
        "dgGspuceK",
        long_with_value=("home", "shell", "gid", "uid", "gecos", "ingroup", "password"),
    )
    if not operands:
        if invocation.name == "adduser":
            return invocation.fail("Only one or two names allowed.")
        invocation.err("Usage: useradd [options] LOGIN\n")
        return 2
    if not shell.is_root:
        if invocation.name == "adduser":
            return invocation.fail("Only root may add a user or group to the system.")
        return invocation.fail("Permission denied.", 1)
    name = operands[0]
    entries = _passwd_entries(shell)
    if any(entry[0] == name for entry in entries):
        if invocation.name == "adduser":
            return invocation.fail(f"The user `{name}' already exists.")
        return invocation.fail(f"user '{name}' already exists", 9)
    uid = parse_int(options.get("u", "") or options.get("--uid", "")) or _next_id(entries)
    gid = uid
    home = options.get("d") or options.get("--home") or f"/home/{name}"
    login_shell = (
        options.get("s")
        or options.get("--shell")
        or ("/bin/bash" if invocation.name == "adduser" else "/bin/sh")
    )
    with _as_root(shell):
        shell.fs.write(
            "/etc/passwd", encode(f"{name}:x:{uid}:{gid}::{home}:{login_shell}\n"), append=True
        )
        shell.fs.write("/etc/group", encode(f"{name}:x:{gid}:\n"), append=True)
        hashed = options.get("p") or options.get("--password") or "!"
        changed = int(_now(shell) // 86_400)
        shell.fs.write(
            "/etc/shadow", encode(f"{name}:{hashed}:{changed}:0:99999:7:::\n"), append=True
        )
        if invocation.name == "adduser" or "m" in options:
            with suppress(FilesystemError):
                shell.fs.mkdir(home, parents=True)
    if invocation.name == "adduser":
        invocation.out(
            f"Adding user `{name}' ...\nAdding new group `{name}' ({gid}) ...\n"
            f"Adding new user `{name}' ({uid}) with group `{name}' ...\n"
            f"Creating home directory `{home}' ...\nCopying files from `/etc/skel' ...\n"
        )
        disabled = "--disabled-password" in options or "--disabled-login" in options
        if not disabled and shell.interactive and not invocation.piped_input:
            _PasswordPrompt(name).start(invocation)
    return 0


@command("userdel", "deluser")
def userdel(invocation: Invocation) -> int:
    shell = invocation.shell
    _, operands = split_options(invocation.args[1:])
    if not operands:
        invocation.err(f"Usage: {invocation.name} [options] LOGIN\n")
        return 2
    if not shell.is_root:
        return invocation.fail("Permission denied.", 1)
    name = operands[0]
    if name == "root":
        return invocation.fail("user root is currently used by process 1", 8)
    entries = _passwd_entries(shell)
    if not any(entry[0] == name for entry in entries):
        return invocation.fail(f"user '{name}' does not exist", 6)
    with _as_root(shell):
        for path in ("/etc/passwd", "/etc/shadow"):
            lines = decode(shell.fs.read(path)).splitlines(keepends=True)
            kept = [line for line in lines if line.split(":", 1)[0] != name]
            shell.fs.write(path, encode("".join(kept)))
    return 0


@command("usermod", "groupadd", "gpasswd")
def usermod(invocation: Invocation) -> int:
    shell = invocation.shell
    if not shell.is_root:
        return invocation.fail("Permission denied.", 1)
    _, operands = split_options(invocation.args[1:], "aGgdslpuce")
    if not operands:
        invocation.err(f"Usage: {invocation.name} [options] LOGIN\n")
        return 2
    if invocation.name == "groupadd":
        entries = _group_entries(shell)
        name = operands[0]
        if any(entry[0] == name for entry in entries):
            return invocation.fail(f"group '{name}' already exists", 9)
        with _as_root(shell):
            shell.fs.write("/etc/group", encode(f"{name}:x:{_next_id(entries)}:\n"), append=True)
        return 0
    if not any(entry[0] == operands[-1] for entry in _passwd_entries(shell)):
        return invocation.fail(f"user '{operands[-1]}' does not exist", 6)
    return 0


# Privileges and services


@command("sudo")
def sudo(invocation: Invocation) -> int:
    shell = invocation.shell
    args = invocation.args[1:]
    while args and args[0].startswith("-"):
        option = args.pop(0)
        if option in ("-u", "-g", "-C", "-p") and args:
            args.pop(0)
        if option in ("-l", "--list"):
            invocation.out(
                f"User {shell.username} may run the following commands on "
                f"{shell.profile.hostname}:\n"
                "    (ALL : ALL) ALL\n"
            )
            return 0
    if not args or invocation.depth >= MAX_DEPTH:
        return 0
    invocation.args = args
    return shell.dispatch(invocation)


@command("su")
def su(invocation: Invocation) -> int:
    shell = invocation.shell
    options, operands = split_options(invocation.args[1:], "cs", long_with_value=("command",))
    command_text = options.get("c") or options.get("--command")
    user = next((operand for operand in operands if operand != "-"), "root")
    if not any(entry[0] == user for entry in _passwd_entries(shell)):
        return invocation.fail(f"user {user} does not exist")
    if not shell.is_root:
        invocation.out("Password: ")
        invocation.err("\nsu: Authentication failure\n")
        return 1
    if command_text and invocation.depth < MAX_DEPTH:
        return shell.run(
            command_text,
            stdout=invocation.stdout,
            stderr=invocation.stderr,
            depth=invocation.depth + 1,
        )
    return 0


def _unit(name: str) -> str:
    return name.removesuffix(".service")


@command("systemctl")
def systemctl(invocation: Invocation) -> int:
    shell = invocation.shell
    _, operands = split_options(invocation.args[1:])
    if not operands:
        invocation.out(
            "  UNIT                       LOAD   ACTIVE SUB     DESCRIPTION\n"
            + "".join(
                f"  {name + '.service':<26} loaded active running {description}\n"
                for name, description in _SERVICES.items()
                if name != "sshd"
            )
        )
        return 0
    action, units = operands[0], [_unit(unit) for unit in operands[1:]]
    if action in ("daemon-reload", "list-units", "list-unit-files"):
        return 0 if shell.is_root or action.startswith("list") else _auth_required(invocation)
    status = 0
    for unit in units:
        known = unit in _SERVICES or shell.fs.exists(f"/etc/systemd/system/{unit}.service")
        if action == "status":
            if not known:
                invocation.err(f"Unit {unit}.service could not be found.\n")
                status = 4
                continue
            description = _SERVICES.get(unit, unit)
            started = time.strftime(
                "%a %Y-%m-%d %H:%M:%S UTC", time.gmtime(shell.profile.boot_time + 9)
            )
            invocation.out(
                f"● {unit}.service - {description}\n"
                f"     Loaded: loaded (/lib/systemd/system/{unit}.service; enabled; "
                "vendor preset: enabled)\n"
                f"     Active: active (running) since {started}; "
                f"{int((_now(shell) - shell.profile.boot_time) // 86400)} days ago\n"
            )
            continue
        if not shell.is_root:
            return _auth_required(invocation)
        if not known:
            verb = "enable" if action in ("enable", "disable") else action
            invocation.err(f"Failed to {verb} unit: Unit {unit}.service not found.\n")
            status = 5
            continue
        if action == "enable" and unit not in _SERVICES:
            invocation.err(
                "Created symlink /etc/systemd/system/multi-user.target.wants/"
                f"{unit}.service → /etc/systemd/system/{unit}.service.\n"
            )
    return status


def _auth_required(invocation: Invocation) -> int:
    invocation.err("Failed to execute operation: Interactive authentication required.\n")
    return 1


@command("service")
def service(invocation: Invocation) -> int:
    args = invocation.args[1:]
    if not args:
        invocation.err(
            "Usage: service < option > | --status-all | "
            "[ service_name [ command | --full-restart ] ]\n"
        )
        return 1
    if args[0] == "--status-all":
        invocation.out("".join(f" [ + ]  {name}\n" for name in sorted(_SERVICES) if name != "sshd"))
        return 0
    invocation.args = ["systemctl", args[1] if len(args) > 1 else "status", args[0]]
    return systemctl(invocation)


@command("reboot", "shutdown", "poweroff", "halt")
def reboot(invocation: Invocation) -> int:
    shell = invocation.shell
    if not shell.is_root:
        invocation.err(
            "Failed to set wall message, ignoring: Interactive authentication required.\n"
            f"Failed to {invocation.name} system via logind: Interactive authentication required.\n"
        )
        return 1
    if invocation.name == "shutdown" and not any(
        arg in ("now", "-r", "-h", "+0") for arg in invocation.args[1:]
    ):
        when = time.strftime("%a %Y-%m-%d %H:%M:%S UTC", time.gmtime(_now(shell) + 60))
        invocation.out(f"Shutdown scheduled for {when}, use 'shutdown -c' to cancel.\n")
        return 0
    if "-c" in invocation.args:
        return 0
    raise ExitShell(0)


@command("iptables", "ip6tables")
def iptables(invocation: Invocation) -> int:
    if not invocation.shell.is_root:
        invocation.err(
            f"{invocation.name} v1.8.4 (legacy): can't initialize {invocation.name} table "
            "`filter': Permission denied (you must be root)\n"
            "Perhaps iptables or your kernel needs to be upgraded.\n"
        )
        return 3
    if any(arg in ("-L", "--list", "-S") for arg in invocation.args[1:]):
        invocation.out(
            "Chain INPUT (policy ACCEPT)\ntarget     prot opt source               destination\n\n"
            "Chain FORWARD (policy ACCEPT)\ntarget     prot opt source               "
            "destination\n\nChain OUTPUT (policy ACCEPT)\ntarget     prot opt source               "
            "destination\n"
        )
    return 0


@command("ufw")
def ufw(invocation: Invocation) -> int:
    if not invocation.shell.is_root:
        invocation.err("ERROR: You need to be root to run this script\n")
        return 1
    action = invocation.args[1] if len(invocation.args) > 1 else ""
    messages = {
        "status": "Status: inactive\n",
        "disable": "Firewall stopped and disabled on system startup\n",
        "enable": "Firewall is active and enabled on system startup\n",
        "allow": "Rules updated\nRules updated (v6)\n",
        "deny": "Rules updated\nRules updated (v6)\n",
    }
    invocation.out(messages.get(action, ""))
    return 0


# Interpreters


@command("sh", "bash", "dash", "rbash", "ash")
def sh(invocation: Invocation) -> int:
    shell = invocation.shell
    options, operands = split_options(invocation.args[1:], "co")
    if "c" in options:
        if invocation.depth >= MAX_DEPTH:
            return 0
        invocation.tag("command:execution")
        return shell.run(
            options["c"],
            stdout=invocation.stdout,
            stderr=invocation.stderr,
            stdin=invocation.stdin,
            depth=invocation.depth + 1,
        )
    if operands:
        path = operands[0]
        try:
            text = decode(shell.fs.read(path, shell.cwd))
        except FilesystemError as error:
            message = "No such file or directory" if error.code == "ENOENT" else error.message
            invocation.err(f"{invocation.name}: {path}: {message}\n")
            return 127 if error.code == "ENOENT" else 126
        invocation.tag("command:execution")
        return shell.run_script(text, invocation, path)
    if invocation.piped_input:
        invocation.tag("command:execution")
        return shell.run_script(invocation.text(), invocation, "-")
    return 0


@command("python3", "python3.8", "perl")
def interpreter(invocation: Invocation) -> int:
    args = invocation.args[1:]
    if any(arg in ("-V", "--version", "-v") for arg in args):
        if invocation.name == "perl":
            invocation.out(
                "\nThis is perl 5, version 30, subversion 0 (v5.30.0) built for "
                "x86_64-linux-gnu-thread-multi\n"
            )
        else:
            invocation.out("Python 3.8.10\n")
        return 0
    script = next((arg for arg in args if not arg.startswith("-")), None)
    runs_file = script is not None and not any(arg in ("-c", "-e") for arg in args)
    if runs_file and script is not None and not invocation.fs.exists(script, invocation.cwd):
        if invocation.name == "perl":
            return invocation.fail(
                f'Can\'t open perl script "{script}": No such file or directory', 2
            )
        invocation.err(
            f"{invocation.name}: can't open file '{script}': [Errno 2] No such file or directory\n"
        )
        return 2
    return 0


@command("nohup")
def nohup(invocation: Invocation) -> int:
    shell = invocation.shell
    args = invocation.args[1:]
    if not args:
        return invocation.fail("missing operand", 125)
    if invocation.depth >= MAX_DEPTH:
        return 0
    child = Invocation(shell, list(args), invocation.stdin, depth=invocation.depth + 1)
    status = shell.dispatch(child)
    invocation.err("nohup: ignoring input and appending output to 'nohup.out'\n")
    if child.stdout:
        with suppress(FilesystemError):
            shell.fs.write("nohup.out", bytes(child.stdout), shell.cwd, append=True)
    invocation.err(bytes(child.stderr))
    return status


@command("timeout")
def timeout(invocation: Invocation) -> int:
    args = [arg for arg in invocation.args[1:] if not arg.startswith("-")]
    if len(args) < 2:
        return invocation.fail("missing operand", 125)
    if invocation.depth >= MAX_DEPTH:
        return 0
    invocation.args = args[1:]
    return invocation.shell.dispatch(invocation)


@command("which")
def which(invocation: Invocation) -> int:
    shell = invocation.shell
    _, operands = split_options(invocation.args[1:])
    status = 0
    for name in operands:
        path = shell.which(name)
        if path is None:
            status = 1
        else:
            invocation.out(path + "\n")
    return status
