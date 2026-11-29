import asyncio
import hashlib
from pathlib import Path
from typing import Any

import pytest

from honeypot.deception.remote.ssh._compat import asyncssh
from honeypot.plugins.base import InteractionLevel
from honeypot.telemetry.events import EventType
from tests.integration.conftest import PluginStarter, RunningPlugin

FAST: dict[str, Any] = {"failure_delay_seconds": 0, "host_key_types": ["ed25519"]}


@pytest.fixture
async def ssh(start_plugin: PluginStarter) -> RunningPlugin:
    return await start_plugin("ssh", FAST)


def client_options(**overrides: Any) -> dict[str, Any]:
    options: dict[str, Any] = {
        "known_hosts": None,
        "client_keys": None,
        "agent_path": None,
        "config": None,
        "username": "root",
        "password": "toor",
    }
    options.update(overrides)
    return options


async def connect(running: RunningPlugin, **overrides: Any) -> asyncssh.SSHClientConnection:
    return await asyncssh.connect("127.0.0.1", running.port(), **client_options(**overrides))


async def test_version_and_algorithms_look_like_openssh(ssh: RunningPlugin) -> None:
    reader, writer = await asyncio.open_connection("127.0.0.1", ssh.port())
    banner = await asyncio.wait_for(reader.readline(), 5)
    assert banner == b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.11\r\n"
    writer.write(b"SSH-2.0-Go\r\n")
    await writer.drain()
    # The server answers a version with its key exchange offer.
    kexinit = await asyncio.wait_for(reader.read(4096), 5)
    assert b"curve25519-sha256" in kexinit
    assert b"mlkem768x25519-sha256" not in kexinit
    assert b"chacha20-poly1305@openssh.com" in kexinit
    writer.close()
    await ssh.flush()
    (identified,) = ssh.events(EventType.CLIENT_IDENTIFIED)
    assert identified.data == {"software": "Go", "detail": "SSH-2.0-Go"}
    assert "client:go" in identified.tags


async def test_password_login_and_command_execution(ssh: RunningPlugin) -> None:
    async with await connect(ssh) as connection:
        result = await connection.run("uname -a; id", check=False)
        assert result.exit_status == 0
        assert isinstance(result.stdout, str)
        assert result.stdout.startswith("Linux web01 5.4.0-169-generic")
        assert "uid=0(root)" in result.stdout
        missing = await connection.run("nosuchtool", check=False)
        assert missing.exit_status == 127
        assert missing.stdout == "bash: line 1: nosuchtool: command not found\n"
    await ssh.flush()
    (attempt,) = ssh.events(EventType.AUTHENTICATION_ATTEMPT)
    assert attempt.data["method"] == "password"
    assert attempt.data["username"] == "root"
    assert attempt.data["password"] == "toor"
    (success,) = ssh.events(EventType.AUTHENTICATION_SUCCESS)
    assert success.data == {"method": "password", "username": "root"}
    commands = [event.data["command"] for event in ssh.events(EventType.COMMAND_EXECUTED)]
    assert commands == ["uname -a; id", "nosuchtool"]
    (identified,) = ssh.events(EventType.CLIENT_IDENTIFIED)
    assert identified.data["software"].startswith("AsyncSSH_")
    (started,) = ssh.events(EventType.SESSION_STARTED)
    assert started.data["interaction_level"] == InteractionLevel.SYSTEM


async def test_failed_logins_are_recorded_and_limited(ssh: RunningPlugin) -> None:
    with pytest.raises(asyncssh.PermissionDenied):
        await connect(ssh, password="")
    await ssh.flush()
    attempts = ssh.events(EventType.AUTHENTICATION_ATTEMPT)
    assert attempts
    assert all(event.data["password"] == "" for event in attempts)
    assert not ssh.events(EventType.AUTHENTICATION_SUCCESS)


async def test_public_keys_are_recorded_and_refused(ssh: RunningPlugin) -> None:
    key = asyncssh.generate_private_key("ssh-ed25519")
    with pytest.raises(asyncssh.PermissionDenied):
        await connect(ssh, client_keys=[key], password=None, username="deploy")
    await ssh.flush()
    attempts = ssh.events(EventType.AUTHENTICATION_ATTEMPT)
    assert len(attempts) == 1
    assert attempts[0].data["method"] == "publickey"
    assert attempts[0].data["username"] == "deploy"
    assert attempts[0].data["key_fingerprint"] == key.get_fingerprint()


async def test_interactive_shell(ssh: RunningPlugin) -> None:
    async with await connect(ssh) as connection:
        process = await connection.create_process(term_type="xterm", term_size=(80, 24))
        output = await asyncio.wait_for(process.stdout.readuntil("# "), 5)
        assert "Welcome to Ubuntu 20.04.6 LTS" in output
        assert output.endswith("root@web01:~# ")
        process.stdin.write("cd /tmp; pwd\n")
        output = await asyncio.wait_for(process.stdout.readuntil("/tmp# "), 5)
        assert "/tmp\r\n" in output
        process.stdin.write("exit\n")
        await asyncio.wait_for(process.wait_closed(), 5)
    await ssh.flush()
    commands = ssh.events(EventType.COMMAND_EXECUTED)
    assert [event.data["command"] for event in commands] == ["cd /tmp; pwd", "exit"]
    assert commands[1].data["working_directory"] == "/tmp"


async def test_shell_without_terminal_runs_each_line(ssh: RunningPlugin) -> None:
    async with await connect(ssh) as connection:
        result = await connection.run(input="echo one\necho two\n", check=False)
        assert result.stdout == "one\ntwo\n"
    await ssh.flush()
    commands = [event.data["command"] for event in ssh.events(EventType.COMMAND_EXECUTED)]
    assert commands == ["echo one", "echo two"]


async def test_scp_upload_is_recorded_and_kept(ssh: RunningPlugin, tmp_path: Path) -> None:
    payload = b"\x7fELF" + bytes(range(256)) * 4
    source = tmp_path / "bot.x86"
    source.write_bytes(payload)
    async with await connect(ssh) as connection:
        await asyncssh.scp(str(source), (connection, "/tmp/"))
        result = await connection.run("ls -l /tmp/bot.x86; sha256sum /tmp/bot.x86", check=False)
    assert isinstance(result.stdout, str)
    assert hashlib.sha256(payload).hexdigest() in result.stdout
    await ssh.flush()
    (upload,) = ssh.events(EventType.FILE_UPLOADED)
    assert upload.data["filename"] == "/tmp/bot.x86"
    assert upload.data["size"] == len(payload)
    assert upload.data["sha256"] == hashlib.sha256(payload).hexdigest()
    assert upload.data["truncated"] is False


async def test_port_forwarding_is_refused_and_recorded(ssh: RunningPlugin) -> None:
    async with await connect(ssh) as connection:
        with pytest.raises(asyncssh.ChannelOpenError):
            await connection.open_connection("198.51.100.20", 25)
    await ssh.flush()
    (probe,) = ssh.events(EventType.SERVICE_ENUMERATED)
    assert probe.data["rule_id"] == "ssh-direct-tcpip"
    assert probe.data["resource"] == "198.51.100.20:25"


async def test_capture_only_mode(start_plugin: PluginStarter) -> None:
    running = await start_plugin("ssh", {**FAST, "credentials": []})
    with pytest.raises(asyncssh.PermissionDenied):
        await connect(running)
    await running.flush()
    (started,) = running.events(EventType.SESSION_STARTED)
    assert started.data["interaction_level"] == InteractionLevel.APPLICATION
    assert running.events(EventType.AUTHENTICATION_ATTEMPT)


async def test_non_ssh_client_is_recorded(ssh: RunningPlugin) -> None:
    reader, writer = await asyncio.open_connection("127.0.0.1", ssh.port())
    await reader.readline()
    writer.write(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    await writer.drain()
    await asyncio.wait_for(reader.read(), 5)
    writer.close()
    await ssh.flush()
    assert ssh.events(EventType.PROTOCOL_VIOLATION)
    (closed,) = ssh.events(EventType.CONNECTION_CLOSED)
    assert closed.data["reason"] == "completed"


async def test_host_keys_are_kept_in_the_directory(
    start_plugin: PluginStarter, tmp_path: Path
) -> None:
    directory = tmp_path / "keys"
    first = await start_plugin("ssh", {**FAST, "host_key_directory": str(directory)})
    async with await connect(first) as connection:
        key = connection.get_server_host_key()
    await first.flush()
    stored = directory / "ssh_host_ed25519_key"
    assert stored.stat().st_mode & 0o777 == 0o600
    second = await start_plugin("ssh", {**FAST, "host_key_directory": str(directory)})
    async with await connect(second) as connection:
        again = connection.get_server_host_key()
    assert key is not None
    assert again is not None
    assert key.public_data == again.public_data
