"""Network tools. None of them touches the network.

Each command prints the failure a host without outbound access would show, so
downloads and connections fail convincingly while the attempt is recorded. Host
names are never resolved.
"""

import ipaddress
import time
from urllib.parse import urlsplit

from honeypot.deception.shell.commands.base import COMMANDS, classify, command, split_options
from honeypot.deception.shell.shell import MAX_DEPTH, Invocation


def _host(target: str) -> str:
    """Return the host part of a URL or ``host:port`` without resolving it."""
    if "://" not in target:
        target = "//" + target
    try:
        host = urlsplit(target).hostname or ""
    except ValueError:
        host = ""
    return host


def _is_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _port(target: str, default: int) -> int:
    if "://" not in target:
        target = "//" + target
    try:
        port = urlsplit(target).port
    except ValueError:
        return default
    return port or default


def _urls(operands: list[str]) -> list[str]:
    return [operand for operand in operands if operand and not operand.startswith("-")]


def _busybox_banner(invocation: Invocation) -> str:
    """The first line of BusyBox's usage messages."""
    profile = invocation.shell.profile
    built = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(profile.kernel_build_time))
    return f"BusyBox v{profile.definition.busybox or '1.30.1'} ({built}) multi-call binary.\n"


_DOWNLOAD_USAGE = {
    "wget": (
        "wget [-cqS] [--spider] [-O FILE] [-o LOGFILE] [--header STR]\n"
        "\t[--post-data STR | --post-file FILE] [-Y on/off]\n"
        "\t[--no-check-certificate] [-P DIR] [-U AGENT] [-T SEC] URL...\n\n"
        "Retrieve files via HTTP or FTP\n"
    ),
    "tftp": "tftp [OPTIONS] HOST [PORT]\n\nTransfer a file from/to tftp server\n",
    "ftpget": ("ftpget [OPTIONS] HOST [LOCAL_FILE] REMOTE_FILE\n\nDownload a file via FTP\n"),
}


def _busybox_download(invocation: Invocation, applet: str, args: list[str]) -> int:
    """How BusyBox's download tools fail without outbound access."""
    invocation.tag("command:download")
    if applet == "wget":
        _, operands = split_options(args, "OPTU")
        target = next(iter(_urls(operands)), "")
    else:
        target = next((arg for arg in args if not arg.startswith("-") and "." in arg), "")
    if not target:
        invocation.err(f"{_busybox_banner(invocation)}\nUsage: {_DOWNLOAD_USAGE[applet]}")
        return 1
    url = target if "://" in target else f"http://{target}"
    host = _host(url) if applet == "wget" else target
    if not _is_address(host):
        invocation.err(f"{applet}: bad address '{host}'\n")
    elif applet == "tftp":
        invocation.err("tftp: timeout\n")
    else:
        if applet == "wget":
            shown = urlsplit(url).netloc.rpartition("@")[2]
            invocation.err(f"Connecting to {shown} ({host}:{_port(url, 80)})\n")
        invocation.err(f"{applet}: can't connect to remote host ({host}): Connection refused\n")
    return 1


@command("tftp", "ftpget")
def busybox_transfer(invocation: Invocation) -> int:
    return _busybox_download(invocation, invocation.name, invocation.args[1:])


@command("ifconfig")
def ifconfig(invocation: Invocation) -> int:
    network = invocation.shell.profile.definition.network
    interface = ipaddress.ip_interface(f"{network.address}/{network.prefix}")
    invocation.out(
        f"{network.interface:<9} Link encap:Ethernet  HWaddr {network.mac.upper()}  \n"
        f"          inet addr:{network.address}  Bcast:{interface.network.broadcast_address}  "
        f"Mask:{interface.netmask}\n"
        f"          UP BROADCAST RUNNING MULTICAST  MTU:{network.mtu}  Metric:1\n\n"
        "lo        Link encap:Local Loopback  \n"
        "          inet addr:127.0.0.1  Mask:255.0.0.0\n"
        "          UP LOOPBACK RUNNING  MTU:65536  Metric:1\n\n"
    )
    return 0


@command("route")
def route(invocation: Invocation) -> int:
    network = invocation.shell.profile.definition.network
    interface = ipaddress.ip_interface(f"{network.address}/{network.prefix}")
    anywhere = str(ipaddress.IPv4Address(0))
    invocation.out(
        "Kernel IP routing table\n"
        "Destination     Gateway         Genmask         Flags Metric Ref    Use Iface\n"
        f"{anywhere:<15} {network.gateway:<15} {anywhere:<15} UG    0      0        0 "
        f"{network.interface}\n"
        f"{interface.network.network_address!s:<15} {anywhere:<15} {interface.netmask!s:<15} "
        f"U     0      0        0 {network.interface}\n"
    )
    return 0


@command("wget")
def wget(invocation: Invocation) -> int:
    if invocation.shell.ash:
        return _busybox_download(invocation, "wget", invocation.args[1:])
    options, operands = split_options(
        invocation.args[1:],
        "OPotTUe",
        long_with_value=("output-document", "user-agent", "header", "tries", "timeout"),
    )
    urls = _urls(operands)
    if not urls:
        invocation.err(
            "wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\n"
            "Try `wget --help' for more options.\n"
        )
        return 1
    quiet = "q" in options or "--quiet" in options
    status = 0
    for url in urls[:16]:
        shown = url if "://" in url else f"http://{url}"
        host = _host(shown)
        if quiet:
            status = 4
            continue
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(invocation.shell.now()))
        invocation.err(f"--{stamp}--  {shown}\n")
        if _is_address(host):
            port = _port(shown, 443 if shown.startswith("https") else 80)
            invocation.err(f"Connecting to {host}:{port}... failed: Connection refused.\n")
        else:
            invocation.err(
                f"Resolving {host} ({host})... failed: Temporary failure in name resolution.\n"
                f"wget: unable to resolve host address \u2018{host}\u2019\n"
            )
        status = 4
    return status


@command("curl")
def curl(invocation: Invocation) -> int:
    options, operands = split_options(
        invocation.args[1:],
        "oOAHdXeuxTFmwr",
        long_with_value=(
            "output",
            "user-agent",
            "header",
            "data",
            "request",
            "max-time",
            "connect-timeout",
            "proxy",
            "user",
        ),
    )
    urls = _urls(operands)
    if not urls:
        invocation.err("curl: try 'curl --help' or 'curl --manual' for more information\n")
        return 2
    silent = "s" in options or "--silent" in options
    show_errors = "S" in options or "--show-error" in options
    host = _host(urls[0])
    if not host:
        if not silent or show_errors:
            invocation.err("curl: (3) URL using bad/illegal format or missing URL\n")
        return 3
    if _is_address(host):
        port = _port(urls[0], 443 if urls[0].startswith("https") else 80)
        message = f"curl: (7) Failed to connect to {host} port {port}: Connection refused\n"
        status = 7
    else:
        message = f"curl: (6) Could not resolve host: {host}\n"
        status = 6
    if not silent or show_errors:
        invocation.err(message)
    return status


@command("ping", "ping6")
def ping(invocation: Invocation) -> int:
    options, operands = split_options(invocation.args[1:], "cwWisIt")
    if not operands:
        invocation.err("ping: usage error: Destination address required\n")
        return 1
    ash = invocation.shell.ash
    host = operands[0] if ash else operands[-1]
    if not _is_address(host):
        if ash:
            invocation.err(f"ping: bad address '{host}'\n")
            return 1
        invocation.err(f"ping: {host}: Temporary failure in name resolution\n")
        return 2
    count = options.get("c", "4")
    sent = int(count) if count.isdigit() and 0 < int(count) <= 100 else 4
    if ash:
        address = invocation.shell.profile.definition.network.address
        if host == address or host.startswith("127."):
            times = [0.18 + index * 37 % 60 / 1000 for index in range(sent)]
            replies = "".join(
                f"64 bytes from {host}: seq={index} ttl=64 time={value:.3f} ms\n"
                for index, value in enumerate(times)
            )
            average = sum(times) / sent
            invocation.out(
                f"PING {host} ({host}): 56 data bytes\n{replies}\n"
                f"--- {host} ping statistics ---\n"
                f"{sent} packets transmitted, {sent} packets received, 0% packet loss\n"
                f"round-trip min/avg/max = {min(times):.3f}/{average:.3f}/{max(times):.3f} ms\n"
            )
            return 0
        invocation.out(
            f"PING {host} ({host}): 56 data bytes\n\n--- {host} ping statistics ---\n"
            f"{sent} packets transmitted, 0 packets received, 100% packet loss\n"
        )
        return 1
    invocation.out(
        f"PING {host} ({host}) 56(84) bytes of data.\n\n--- {host} ping statistics ---\n"
        f"{sent} packets transmitted, 0 received, 100% packet loss, time {sent * 1000 - 990}ms\n\n"
    )
    return 1


@command("nc", "netcat", "ncat")
def nc(invocation: Invocation) -> int:
    options, operands = split_options(invocation.args[1:], "pswixXqe")
    if "l" in options:
        return 0
    if len(operands) < 2:
        invocation.err(
            "usage: nc [-46CDdFhklNnrStUuvZz] [-I length] [-i interval] [-M ttl]\n"
            "\t  [-m minttl] [-O length] [-P proxy_username] [-p source_port]\n"
            "\t  [-q seconds] [-s source] [-T keyword] [-V rtable] [-W recvlimit] "
            "[-w timeout]\n\t  [-X proxy_protocol] [-x proxy_address[:port]] "
            "[destination] [port]\n"
        )
        return 1
    host, port = operands[0], operands[1]
    if not _is_address(host):
        invocation.err(
            f'nc: getaddrinfo for host "{host}" port {port}: Temporary failure in name resolution\n'
        )
        return 1
    if "v" in options or "z" in options:
        invocation.err(f"nc: connect to {host} port {port} (tcp) failed: Connection refused\n")
    return 1


@command("ssh", "scp", "sftp", "rsync")
def ssh(invocation: Invocation) -> int:
    options, operands = split_options(invocation.args[1:], "pPiloFcJLRDWeE")
    targets = [operand for operand in operands if "@" in operand or ":" in operand]
    if invocation.name == "ssh" and operands:
        targets = [operands[0]]
    if not targets:
        if invocation.name == "rsync" and len(operands) >= 2:
            return 0
        usage = {
            "ssh": "usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface] destination "
            "[command]\n",
            "scp": "usage: scp [-346BCpqrTv] [-c cipher] [-F ssh_config] [-i identity_file] "
            "source ... target\n",
            "sftp": "usage: sftp [-46aCfNpqrv] [-B buffer_size] [-b batchfile] destination\n",
            "rsync": "rsync  version 3.1.3  protocol version 31\n",
        }[invocation.name]
        invocation.err(usage)
        return 255 if invocation.name == "ssh" else 1
    target = targets[0]
    host = target.split("@", 1)[-1].split(":", 1)[0]
    port = options.get("p") or options.get("P") or "22"
    if _is_address(host):
        invocation.err(f"ssh: connect to host {host} port {port}: Connection refused\n")
    else:
        invocation.err(
            f"ssh: Could not resolve hostname {host}: Temporary failure in name resolution\n"
        )
    if invocation.name == "scp":
        invocation.err("lost connection\n")
        return 1
    if invocation.name == "rsync":
        invocation.err(
            "rsync: connection unexpectedly closed (0 bytes received so far) [Receiver]\n"
            "rsync error: unexplained error (code 255) at io.c(235) [Receiver=3.1.3]\n"
        )
        return 255
    if invocation.name == "sftp":
        invocation.err("Connection closed\n")
    return 255


@command("telnet")
def telnet(invocation: Invocation) -> int:
    operands = [arg for arg in invocation.args[1:] if not arg.startswith("-")]
    if not operands:
        return 0
    host = operands[0]
    port = operands[1] if len(operands) > 1 else "23"
    if _is_address(host):
        invocation.out(f"Trying {host}...\n")
        invocation.err("telnet: Unable to connect to remote host: Connection refused\n")
    else:
        invocation.err(
            f"telnet: could not resolve {host}/{port}: Temporary failure in name resolution\n"
        )
    return 1


@command("dig", "nslookup", "host")
def dig(invocation: Invocation) -> int:
    if invocation.name == "host":
        invocation.out(";; connection timed out; no servers could be reached\n")
        return 1
    if invocation.name == "nslookup":
        invocation.out(";; connection timed out; no servers could be reached\n\n")
        return 1
    names = [arg for arg in invocation.args[1:] if not arg.startswith(("-", "+", "@"))]
    invocation.out(
        f"\n; <<>> DiG 9.16.1-Ubuntu <<>> {' '.join(names)}\n"
        ";; global options: +cmd\n"
        ";; connection timed out; no servers could be reached\n"
    )
    return 9


@command("apt", "apt-get")
def apt(invocation: Invocation) -> int:
    shell = invocation.shell
    args = [arg for arg in invocation.args[1:] if not arg.startswith("-")]
    action = args[0] if args else ""
    if not action:
        invocation.out("apt 2.0.9 (amd64)\nUsage: apt [options] command\n")
        return 1
    if action in ("update", "upgrade", "install", "remove", "purge") and not shell.is_root:
        invocation.err(
            "E: Could not open lock file /var/lib/dpkg/lock-frontend - open "
            "(13: Permission denied)\n"
            "E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), "
            "are you root?\n"
        )
        return 100
    if action == "update":
        archives = (
            ("http://archive.ubuntu.com/ubuntu", "focal"),
            ("http://archive.ubuntu.com/ubuntu", "focal-updates"),
            ("http://archive.ubuntu.com/ubuntu", "focal-backports"),
            ("http://security.ubuntu.com/ubuntu", "focal-security"),
        )
        for index, (url, suite) in enumerate(archives, 1):
            host = _host(url)
            invocation.out(f"Err:{index} {url} {suite} InRelease\n")
            invocation.out(f"  Temporary failure resolving '{host}'\n")
        invocation.out(
            "Reading package lists... Done\n"
            "W: Failed to fetch http://archive.ubuntu.com/ubuntu/dists/focal/InRelease  "
            "Temporary failure resolving 'archive.ubuntu.com'\n"
            "W: Some index files failed to download. They have been ignored, or old ones "
            "used instead.\n"
        )
        return 0
    if action in ("install", "upgrade", "remove", "purge"):
        invocation.out(
            "Reading package lists... Done\nBuilding dependency tree       \n"
            "Reading state information... Done\n"
        )
        packages = args[1:]
        if action == "install" and packages:
            invocation.err(f"E: Unable to locate package {packages[0]}\n")
            return 100
        invocation.out("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
        return 0
    return 0


@command("dpkg")
def dpkg(invocation: Invocation) -> int:
    if "-l" in invocation.args or "--list" in invocation.args:
        invocation.out(
            "Desired=Unknown/Install/Remove/Purge/Hold\n"
            "| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n"
            "|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n"
            "||/ Name           Version          Architecture Description\n"
            "+++-==============-================-============-=================================\n"
            "ii  bash           5.0-6ubuntu1.2   amd64        GNU Bourne Again SHell\n"
            "ii  nginx          1.18.0-0ubuntu1  all          small, powerful, scalable web "
            "server\n"
            "ii  openssh-server 1:8.2p1-4ubuntu0 amd64        secure shell (SSH) server\n"
        )
    return 0


@command("git")
def git(invocation: Invocation) -> int:
    args = invocation.args[1:]
    if not args:
        invocation.out("usage: git [--version] [--help] [-C <path>] <command> [<args>]\n")
        return 1
    if args[0] == "--version":
        invocation.out("git version 2.25.1\n")
        return 0
    if args[0] == "clone" and len(args) > 1:
        url = next((arg for arg in args[1:] if not arg.startswith("-")), "")
        name = url.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git") or "repository"
        host = _host(url) or url.split("@", 1)[-1].split(":", 1)[0]
        invocation.err(
            f"Cloning into '{name}'...\n"
            f"fatal: unable to access '{url}/': Could not resolve host: {host}\n"
        )
        return 128
    invocation.err("fatal: not a git repository (or any of the parent directories): .git\n")
    return 128


@command("openssl")
def openssl(invocation: Invocation) -> int:
    args = invocation.args[1:]
    if args[:1] == ["version"]:
        invocation.out("OpenSSL 1.1.1f\n")
        return 0
    if args[:1] == ["s_client"]:
        invocation.err("connect:errno=111\n")
        return 1
    return 0


_BUSYBOX_APPLETS = (
    "cat",
    "cp",
    "echo",
    "ls",
    "mkdir",
    "mv",
    "ps",
    "rm",
    "sh",
    "wget",
    "chmod",
    "uname",
    "kill",
    "grep",
    "head",
    "tail",
    "dd",
    "tftp",
    "ftpget",
    "nc",
    "ping",
    "free",
    "df",
    "id",
    "whoami",
    "hostname",
    "sleep",
    "true",
    "false",
    "touch",
    "ln",
    "wc",
    "ifconfig",
    "route",
)


@command("busybox")
def busybox(invocation: Invocation) -> int:
    args = invocation.args[1:]
    version = invocation.shell.profile.definition.busybox
    if not args and version is not None:
        invocation.out(
            f"{_busybox_banner(invocation)}"
            "BusyBox is copyrighted by many authors between 1998-2015.\n"
            "Licensed under GPLv2. See source distribution for detailed\n"
            "copyright notices.\n\n"
            "Usage: busybox [function [arguments]...]\n"
            "   or: busybox --list[-full]\n"
            "   or: busybox --install [-s] [DIR]\n"
            "   or: function [arguments]...\n\n"
            "\tBusyBox is a multi-call binary that combines many common Unix\n"
            "\tutilities into a single executable.\n"
        )
        return 0
    if not args:
        invocation.out(
            "BusyBox v1.30.1 (Ubuntu 1:1.30.1-4ubuntu6.4) multi-call binary.\n"
            "BusyBox is copyrighted by many authors.\n"
            "Licensed under GPLv2. See source distribution for detailed\n"
            "copyright notices.\n\n"
            "Usage: busybox [function [arguments]...]\n"
        )
        return 0
    applet = args[0]
    if applet not in _BUSYBOX_APPLETS:
        invocation.err(f"{applet}: applet not found\n")
        return 127
    if applet in ("tftp", "ftpget", "wget"):
        return _busybox_download(invocation, applet, args[1:])
    spec = COMMANDS.get(applet)
    if spec is None or invocation.depth >= MAX_DEPTH:
        return 0
    invocation.args = args
    classify(invocation)
    return spec.function(invocation)
