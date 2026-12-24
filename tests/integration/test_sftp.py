"""SFTP and command input of the SSH honeypot."""

import asyncio
import hashlib
import inspect
import shutil
from pathlib import Path
from typing import Any

import pytest

from honeypot.deception.remote.ssh._compat import SFTPServerHandler, asyncssh
from honeypot.deception.remote.ssh.sftp import MAX_OPEN_FILES, VirtualSFTPServer
from honeypot.telemetry.events import EventType
from tests.integration.conftest import PluginStarter, RunningPlugin
from tests.integration.test_ssh_honeypot import FAST, connect

PROGRAM = b"\x7fELF" + bytes(range(256)) * 400


@pytest.fixture
async def ssh(start_plugin: PluginStarter) -> RunningPlugin:
    return await start_plugin("ssh", FAST)


def commands(running: RunningPlugin) -> list[str]:
    return [event.data["command"] for event in running.events(EventType.COMMAND_EXECUTED)]


async def test_uploads_are_recorded_and_kept(ssh: RunningPlugin, tmp_path: Path) -> None:
    source = tmp_path / "bot"
    source.write_bytes(PROGRAM)
    async with await connect(ssh) as connection:
        async with connection.start_sftp_client() as sftp:
            await sftp.put(str(source), "/tmp/bot")
            await sftp.chmod("/tmp/bot", 0o755)
            assert (await sftp.stat("/tmp/bot")).size == len(PROGRAM)
        result = await connection.run("ls -l /tmp/bot; sha256sum /tmp/bot", check=False)
    digest = hashlib.sha256(PROGRAM).hexdigest()
    assert isinstance(result.stdout, str)
    assert result.stdout.startswith("-rwxr-xr-x 1 root root")
    assert digest in result.stdout
    await ssh.flush()
    (upload,) = ssh.events(EventType.FILE_UPLOADED)
    assert (upload.data["filename"], upload.data["sha256"]) == ("/tmp/bot", digest)
    assert "ssh:sftp" in upload.tags
    assert ssh.uploaded("ssh:sftp") == [("/tmp/bot", PROGRAM)]
    assert "chmod 755 /tmp/bot" in commands(ssh)


async def test_browsing_and_changing_files(ssh: RunningPlugin) -> None:
    async with await connect(ssh) as connection, connection.start_sftp_client() as sftp:
        assert await sftp.getcwd() == "/root"
        assert "passwd" in await sftp.listdir("/etc")
        async with sftp.open("/etc/hostname") as file:
            assert await file.read() == "web01\n"
        await sftp.mkdir("/tmp/d")
        async with sftp.open("/tmp/d/a", "w") as file:
            await file.write("one")
        async with sftp.open("/tmp/d/a", "a") as file:
            await file.write(" two")
        await sftp.rename("/tmp/d/a", "/tmp/d/b")
        await sftp.symlink("b", "/tmp/d/link")
        await sftp.link("/tmp/d/b", "/tmp/d/c")
        assert await sftp.readlink("/tmp/d/link") == "b"
        async with sftp.open("/tmp/d/link") as file:
            assert await file.read() == "one two"
        await sftp.truncate("/tmp/d/c", 3)
        assert (await sftp.stat("/tmp/d/c")).size == 3
        space = await sftp.statvfs("/")
        assert 0 < space.bavail < space.blocks
        for name in ("b", "c", "link"):
            await sftp.remove(f"/tmp/d/{name}")
        await sftp.rmdir("/tmp/d")
        with pytest.raises(asyncssh.SFTPNoSuchFile):
            await sftp.stat("/tmp/d")
        with pytest.raises(asyncssh.SFTPNoSuchFile):
            await sftp.listdir("/nope")
        with pytest.raises(asyncssh.SFTPFailure):
            await sftp.mkdir("/etc")
        with pytest.raises(asyncssh.SFTPNoSuchFile):
            await sftp.open("/nope/x", "w")
    await ssh.flush()
    assert {"ls /etc", "mkdir /tmp/d", "mv /tmp/d/a /tmp/d/b", "rm /tmp/d/b"} <= set(commands(ssh))
    downloads = [event.data["filename"] for event in ssh.events(EventType.FILE_DOWNLOADED)]
    assert downloads == ["/etc/hostname", "/tmp/d/link"]
    assert [data for _, data in ssh.uploaded("ssh:sftp")] == [b"one", b"one two"]


async def test_the_files_of_this_machine_are_out_of_reach(
    ssh: RunningPlugin, tmp_path: Path
) -> None:
    secret = tmp_path / "secret"
    secret.write_text("real")
    async with await connect(ssh) as connection, connection.start_sftp_client() as sftp:
        for path in (str(secret), f"../../../..{secret}", f"/proc/self/root{secret}"):
            with pytest.raises(asyncssh.SFTPError):
                await sftp.stat(path)
            with pytest.raises(asyncssh.SFTPError):
                await sftp.open(path)
        target = tmp_path / "written"
        with pytest.raises(asyncssh.SFTPError):
            await sftp.open(str(target), "w")
        await sftp.symlink(str(secret), "/tmp/link")
        with pytest.raises(asyncssh.SFTPError):
            await sftp.open("/tmp/link")
    assert not target.exists()
    assert secret.read_text() == "real"


def test_no_method_falls_back_to_the_real_filesystem() -> None:
    # These only convert values. All others would open, list or change real files.
    harmless = {"convert_attrs", "format_longname"}
    inherited = {
        name
        for name, function in inspect.getmembers(asyncssh.SFTPServer, inspect.isfunction)
        if not name.startswith("_") and name not in vars(VirtualSFTPServer)
    }
    assert inherited == harmless
    server = object.__new__(VirtualSFTPServer)
    with pytest.raises(asyncssh.SFTPPermissionDenied):
        server.map_path(b"/etc/passwd")


def test_the_extensions_do_not_name_the_library() -> None:
    names = [name for name, _ in SFTPServerHandler._extensions]
    assert names[0] == b"posix-rename@openssh.com"
    assert all(name.endswith(b"@openssh.com") for name in names)


async def test_limits(start_plugin: PluginStarter) -> None:
    ssh = await start_plugin("ssh", {**FAST, "max_upload_bytes": 1000})
    async with await connect(ssh) as connection, connection.start_sftp_client() as sftp:
        async with sftp.open("/tmp/big", "wb") as file:
            await file.write(bytes(900))
            await file.write(bytes(900))
        async with sftp.open("/tmp/sparse", "wb") as file:
            await file.write(b"x", 10**12)
        files = [await sftp.open("/etc/hostname") for _ in range(MAX_OPEN_FILES)]
        with pytest.raises(asyncssh.SFTPFailure):
            await sftp.open("/etc/hostname")
        for item in files:
            await item.close()
    await ssh.flush()
    big, sparse = ssh.events(EventType.FILE_UPLOADED)
    assert (big.data["size"], big.data["truncated"]) == (1800, True)
    assert sparse.data["truncated"]
    assert [len(data) for _, data in ssh.uploaded("ssh:sftp")] == [900]


async def test_a_file_is_kept_when_the_client_vanishes(ssh: RunningPlugin) -> None:
    connection = await connect(ssh)
    sftp = await connection.start_sftp_client()
    file = await sftp.open("/tmp/part", "wb")
    await file.write(b"half of it")
    connection.abort()
    await asyncio.sleep(0.2)
    await ssh.flush()
    assert ssh.uploaded("ssh:sftp") == [("/tmp/part", b"half of it")]


@pytest.mark.skipif(shutil.which("scp") is None, reason="needs the OpenSSH client")
@pytest.mark.skipif(shutil.which("sshpass") is None, reason="needs sshpass")
@pytest.mark.parametrize("options", [[], ["-O"]], ids=["sftp", "scp"])
async def test_the_openssh_client(ssh: RunningPlugin, tmp_path: Path, options: list[str]) -> None:
    source = tmp_path / "bot"
    source.write_bytes(PROGRAM)
    process = await asyncio.create_subprocess_exec(
        *("sshpass", "-p", "toor", "scp", *options, "-F", "/dev/null"),
        *("-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"),
        *("-o", "PubkeyAuthentication=no", "-P", str(ssh.port())),
        *(str(source), "root@127.0.0.1:/tmp/"),
        stderr=asyncio.subprocess.PIPE,
    )
    _, errors = await asyncio.wait_for(process.communicate(), 20)
    assert process.returncode == 0, errors
    await ssh.flush()
    assert [(name, data) for _, data, name in ssh.contents] == [("/tmp/bot", PROGRAM)]


async def test_a_command_reads_what_the_client_sends(ssh: RunningPlugin) -> None:
    options: dict[str, Any] = {"input": PROGRAM, "encoding": None, "check": False}
    async with await connect(ssh) as connection:
        result = await connection.run("cat > /tmp/x; sha256sum /tmp/x", **options)
        assert isinstance(result.stdout, bytes)
        assert hashlib.sha256(PROGRAM).hexdigest().encode() in result.stdout
        script = b"cd /tmp\necho done\n"
        result = await connection.run("sh", input=script, encoding=None, check=False)
        assert result.stdout == b"done\n"
        # A command that reads nothing answers although the input stays open.
        process = await connection.create_process("uname")
        assert await asyncio.wait_for(process.stdout.read(), 5) == "Linux\n"
    await ssh.flush()
    assert ssh.uploaded("shell:written") == [("/tmp/x", PROGRAM)]
    assert ssh.uploaded("ssh:input") == [(None, script)]


async def test_input_of_a_command_is_limited(start_plugin: PluginStarter) -> None:
    ssh = await start_plugin("ssh", {**FAST, "max_upload_bytes": 1000})
    async with await connect(ssh) as connection:
        await connection.run("sh", input=b"#" * 5000, encoding=None, check=False)
    await ssh.flush()
    (event,) = ssh.events(EventType.FILE_UPLOADED)
    assert (event.data["size"], event.data["truncated"]) == (5000, True)
    assert ssh.uploaded("ssh:input") == [(None, b"#" * 1000)]


async def test_files_written_in_a_shell_are_recorded_at_the_end(ssh: RunningPlugin) -> None:
    async with await connect(ssh) as connection:
        for command in (
            r"echo -ne '\x7f\x45\x4c\x46' > /tmp/.x",
            r"echo -ne '\x02\x01' >> /tmp/.x",
            "cp /bin/busybox /tmp/busybox; rm -f /tmp/.x",
        ):
            await connection.run(command, check=False)
        assert ssh.uploaded("shell:written") == []
    await ssh.flush()
    assert ssh.uploaded("shell:written") == [("/tmp/.x", b"\x7fELF\x02\x01")]
