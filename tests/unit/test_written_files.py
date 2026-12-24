"""Which files a session wrote, and which commands wait for what the client sends."""

import pytest

from honeypot.deception.shell import Shell, reads_input
from honeypot.deception.system import load_builtin_system_profile
from honeypot.deception.system.filesystem import VirtualFilesystem, directory


@pytest.fixture
def files() -> VirtualFilesystem:
    fs = VirtualFilesystem(directory("/"))
    fs.mkdir("/tmp")
    fs.take_written()
    return fs


def test_written_files_are_returned_once(files: VirtualFilesystem) -> None:
    files.write("/tmp/a", b"one")
    files.write("/tmp/a", b" two", append=True)
    assert files.take_written() == [("/tmp/a", b"one two")]
    assert files.take_written() == []


def test_replaced_moved_and_deleted_files_count(files: VirtualFilesystem) -> None:
    files.write("/tmp/a", b"first")
    files.write("/tmp/a", b"second")
    files.rename("/tmp/a", "/tmp/b")
    files.remove("/tmp/b")
    assert files.wrote(b"first")
    assert files.wrote(b"second")
    assert files.take_written() == [("/tmp/b", b"first"), ("/tmp/b", b"second")]


def test_a_file_can_be_left_out(files: VirtualFilesystem) -> None:
    files.write("/tmp/a", b"from the shell")
    files.write("/tmp/a", b"uploaded")
    files.forget_written("/tmp/a")
    files.forget_written("/tmp/missing")
    assert files.take_written() == [("/tmp/a", b"from the shell")]


def test_a_changed_root_and_copies(files: VirtualFilesystem) -> None:
    files.mkdir("/tmp/jail")
    files.rooted("/tmp/jail").write("/x", b"inside")
    copy = files.clone()
    copy.write("/tmp/y", b"copy")
    assert copy.take_written() == [("/tmp/y", b"copy")]
    assert files.take_written() == [("/x", b"inside")]


def shell(found: list[tuple[str, bytes]]) -> Shell:
    return Shell(
        load_builtin_system_profile("ubuntu-server"),
        username="root",
        interactive=False,
        client_address="203.0.113.10",
        on_file=lambda path, data: found.append((path, data)),
    )


def test_a_shell_reports_files_after_each_command() -> None:
    found: list[tuple[str, bytes]] = []
    run = shell(found)
    run.execute("echo -n one > /tmp/a; cp /bin/ls /tmp/ls; touch /tmp/empty")
    assert found == [("/tmp/a", b"one")]
    run.execute("useradd evil; echo 'evil:x' | chpasswd")
    assert [path for path, _ in found if path.startswith("/etc/")] == []


def test_a_program_written_in_pieces_is_reported_once() -> None:
    found: list[tuple[str, bytes]] = []
    run = shell(found)
    run.defers_files = True
    run.execute(r"echo -ne '\x7f\x45\x4c\x46' > /tmp/.x")
    run.execute(r"echo -ne '\x02\x01' >> /tmp/.x; rm /tmp/.x")
    assert found == []
    run.report_files()
    assert found == [("/tmp/.x", b"\x7fELF\x02\x01")]


def test_input_of_the_client_reaches_the_first_command() -> None:
    found: list[tuple[str, bytes]] = []
    run = shell(found)
    output, status = run.execute("cat > /tmp/x; wc -c < /tmp/x", b"\x7fELF\0\xff")
    assert (output.strip(), status) == (b"6", 0)
    assert found == [("/tmp/x", b"\x7fELF\0\xff")]
    assert b"uid=0(root)" in run.execute("sh", b"id\n")[0]


@pytest.mark.parametrize(
    "command",
    [
        "cat > /tmp/x",
        "cd /tmp && cat >x && chmod +x x",
        "sh",
        "bash -s",
        "sudo bash",
        "/bin/busybox cat > x",
        "tee /tmp/x",
        "dd of=/tmp/x",
        "tar xzf - -C /tmp",
        "tar -xz",
        "base64 -d > /tmp/x",
        "gunzip | sh",
        "python3 -",
        "cat - > x",
    ],
)
def test_commands_that_read_what_the_client_sends(command: str) -> None:
    assert reads_input(command)


@pytest.mark.parametrize(
    "command",
    [
        "",
        "uname -a",
        "cat /proc/cpuinfo",
        "cat < /etc/passwd",
        "cat <<EOF\nx\nEOF",
        "echo x | sh",
        "bash -c 'id'",
        "bash -lc 'id'",
        "bash --version",
        "sh /tmp/x.sh",
        "python3 -c 'print(1)'",
        "dd if=/dev/zero of=/tmp/x",
        "tar xzf x.tgz",
        "tar",
        "gzip --version",
        "sudo",
        "'unfinished",
    ],
)
def test_commands_that_do_not(command: str) -> None:
    assert not reads_input(command)
