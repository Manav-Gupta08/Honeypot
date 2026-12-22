import os
import shutil
import time
from importlib import resources
from pathlib import Path

import pytest

from honeypot.deception.auth import (
    DEFAULT_CREDENTIALS,
    CredentialRule,
    accepts_logins,
    is_allowed,
)
from honeypot.deception.system import (
    FilesystemError,
    SystemProfile,
    SystemProfileError,
    VirtualFilesystem,
    builtin_system_profiles,
    load_builtin_system_profile,
    load_system_profile_directory,
)
from honeypot.deception.system.filesystem import directory
from honeypot.deception.system.profile import MAX_PROFILE_FILE_BYTES

DAY = 86_400.0


@pytest.fixture(scope="module")
def profile() -> SystemProfile:
    return load_builtin_system_profile("ubuntu-server")


@pytest.fixture
def fs() -> VirtualFilesystem:
    filesystem = VirtualFilesystem(directory(""))
    filesystem.mkdir("/tmp")
    filesystem.lookup("/tmp").mode = 0o1777
    filesystem.mkdir("/etc")
    filesystem.write("/etc/passwd", b"root:x:0:0::/root:/bin/bash\n")
    return filesystem


def error_code(action: object) -> str:
    assert callable(action)
    with pytest.raises(FilesystemError) as raised:
        action()
    return raised.value.code


# Filesystem


def test_paths_and_files(fs: VirtualFilesystem) -> None:
    assert fs.absolute("../x/./y", "/tmp") == "/x/y"
    fs.write("data", b"one", "/tmp")
    fs.write("/tmp/data", b"two", append=True)
    assert fs.read("/tmp/data") == b"onetwo"
    fs.symlink("/tmp/data", "/tmp/link")
    assert fs.read("/tmp/link") == b"onetwo"
    assert fs.realpath("/tmp/link") == "/tmp/data"
    fs.write("/tmp/link", b"via link")
    assert fs.read("/tmp/data") == b"via link"
    fs.rename("/tmp/data", "/tmp/renamed")
    assert not fs.exists("/tmp/data")
    fs.copy("/tmp/renamed", "/etc")
    assert fs.read("/etc/renamed") == b"via link"
    assert [node.name for node in fs.listdir("/tmp")] == ["link", "renamed"]


def test_directories(fs: VirtualFilesystem) -> None:
    fs.mkdir("/a/b/c", parents=True)
    assert fs.is_dir("/a/b/c")
    assert error_code(lambda: fs.mkdir("/a")) == "EEXIST"
    assert error_code(lambda: fs.rmdir("/a")) == "ENOTEMPTY"
    assert error_code(lambda: fs.rename("/a", "/a/b/inside")) == "EINVAL"
    fs.remove("/a", recursive=True)
    assert not fs.exists("/a")
    assert error_code(lambda: fs.remove("/")) == "EBUSY"
    assert error_code(lambda: fs.read("/etc")) == "EISDIR"
    assert error_code(lambda: fs.read("/missing")) == "ENOENT"


def test_symlink_loops_are_detected(fs: VirtualFilesystem) -> None:
    fs.symlink("/tmp/b", "/tmp/a")
    fs.symlink("/tmp/a", "/tmp/b")
    assert error_code(lambda: fs.read("/tmp/a")) == "ELOOP"
    assert error_code(lambda: fs.write("/tmp/a", b"x")) == "ELOOP"


def test_permissions(fs: VirtualFilesystem) -> None:
    fs.lookup("/etc/passwd").mode = 0o600
    fs.uid = 1000
    assert error_code(lambda: fs.read("/etc/passwd")) == "EACCES"
    assert error_code(lambda: fs.write("/etc/new", b"x")) == "EACCES"
    fs.write("/tmp/mine", b"x")
    assert fs.lookup("/tmp/mine").uid == 1000


def test_quotas(fs: VirtualFilesystem) -> None:
    fs.max_bytes = fs.bytes_written + 10
    fs.max_new_nodes = fs.nodes_created + 2
    fs.write("/tmp/a", b"12345")
    assert error_code(lambda: fs.write("/tmp/a", b"123456", append=True)) == "ENOSPC"
    fs.mkdir("/tmp/d")
    assert error_code(lambda: fs.mkdir("/tmp/e")) == "ENOSPC"


def test_devices(fs: VirtualFilesystem) -> None:
    fs.mkdir("/dev")
    fs.mknod("/dev/null", (1, 3))
    fs.mknod("/dev/full", (1, 7))
    fs.write("/dev/null", b"discarded")
    assert fs.read("/dev/null") == b""
    assert fs.bytes_written == len(b"root:x:0:0::/root:/bin/bash\n")
    assert error_code(lambda: fs.write("/dev/full", b"x")) == "ENOSPC"


def test_clones_are_independent(profile: SystemProfile) -> None:
    first = profile.filesystem.clone()
    second = profile.filesystem.clone(uid=1000)
    first.write("/etc/hostname", b"changed\n")
    assert second.read("/etc/hostname") == b"web01\n"
    assert profile.filesystem.read("/etc/hostname") == b"web01\n"
    assert second.uid == 1000


# Built-in profile


def test_builtin_profile_content(profile: SystemProfile) -> None:
    assert builtin_system_profiles() == [
        "alpine-container",
        "debian-container",
        "embedded-linux",
        "ubuntu-server",
    ]
    fs = profile.filesystem
    passwd = fs.read("/etc/passwd").decode()
    assert passwd.startswith("root:x:0:0:root:/root:/bin/bash\n")
    assert "ubuntu:x:1000:1000:" in passwd
    shadow = fs.read("/etc/shadow").decode().splitlines()
    root_hash = shadow[0].split(":")[1]
    assert root_hash.startswith("$6$")
    assert len(root_hash.split("$")[3]) == 86
    assert fs.lookup("/etc/shadow").mode == 0o640
    assert b'PRETTY_NAME="Ubuntu 20.04.6 LTS"' in fs.read("/etc/os-release")
    assert fs.read("/proc/version").startswith(b"Linux version 5.4.0-169-generic")
    assert fs.read("/usr/bin/ls") == profile.binary
    assert profile.binary.startswith(b"\x7fELF\x02\x01\x01")
    assert fs.realpath("/bin/sh") == "/usr/bin/dash"
    assert fs.lookup("/tmp").mode == 0o1777
    assert fs.lookup("/dev/null").kind == "char"
    assert fs.lookup("/root").mode == 0o700
    assert fs.lookup("/home/ubuntu").uid == 1000
    assert profile.account("ubuntu") is not None
    assert profile.os_name() == "Ubuntu 20.04.6 LTS"


def test_embedded_profile_describes_a_device() -> None:
    embedded = load_builtin_system_profile("embedded-linux", hostname="cam", address="192.0.2.7")
    fs = embedded.filesystem
    assert fs.read("/etc/hostname") == b"cam\n"
    assert fs.read("/etc/hosts") == b"127.0.0.1\tlocalhost\n192.0.2.7\tcam\n"
    assert fs.read("/etc/passwd").startswith(b"root:x:0:0:root:/root:/bin/sh\n")
    assert b"MIPS 74Kc" in fs.read("/proc/cpuinfo")
    assert b"Ubuntu" not in fs.read("/proc/version")
    # A big-endian MIPS executable, as the processor in /proc/cpuinfo runs.
    assert embedded.binary.startswith(b"\x7fELF\x01\x02\x01")
    assert fs.lookup("/etc/init.d/rcS").mode == 0o755
    assert embedded.definition.network.address == "192.0.2.7"
    assert load_builtin_system_profile("embedded-linux").hostname == "gateway"


def test_times_are_plausible(profile: SystemProfile) -> None:
    now = time.time()
    assert profile.install_time < profile.boot_time < now
    assert profile.kernel_build_time < profile.boot_time
    assert profile.kernel_version().startswith("#187-Ubuntu SMP ")
    stamps = {node.mtime for node in profile.filesystem.root.children.values()}
    assert len(stamps) > 1
    assert all(profile.install_time <= stamp <= now for stamp in stamps)
    assert abs(profile.filesystem.lookup("/dev/null").mtime - profile.boot_time) <= 30


def test_motd_placeholders_are_filled(profile: SystemProfile) -> None:
    motd = profile.motd(now=time.time(), users=2)
    assert motd.startswith("Welcome to Ubuntu 20.04.6 LTS (GNU/Linux 5.4.0-169-generic x86_64)")
    assert "{{" not in motd
    assert "Users logged in:       2" in motd


# Profile loading


def copy_builtin(target: Path) -> Path:
    source = resources.files("honeypot.deception.system").joinpath("profiles", "ubuntu-server")
    assert isinstance(source, Path)
    shutil.copytree(source, target)
    return target


def test_custom_profile_directory(tmp_path: Path) -> None:
    root = copy_builtin(tmp_path / "custom")
    (root / "files" / "opt").mkdir()
    (root / "files" / "opt" / "app.conf").write_text("key=value\n")
    loaded = load_system_profile_directory(root)
    assert loaded.filesystem.read("/opt/app.conf") == b"key=value\n"


@pytest.mark.parametrize(
    "name",
    ["../escape", "UPPER", "", "ubuntu-server/../x", "missing"],
)
def test_unknown_builtin_profiles_are_refused(name: str) -> None:
    with pytest.raises(SystemProfileError, match="unknown system profile"):
        load_builtin_system_profile(name)


def test_files_outside_the_profile_are_refused(tmp_path: Path) -> None:
    root = copy_builtin(tmp_path / "custom")
    secret = tmp_path / "secret"
    secret.write_text("host data\n")
    os.symlink(secret, root / "files" / "etc" / "leak")
    with pytest.raises(SystemProfileError, match="resolves outside the profile directory"):
        load_system_profile_directory(root)


def test_linked_directories_are_refused(tmp_path: Path) -> None:
    root = copy_builtin(tmp_path / "custom")
    os.symlink(root / "files", root / "files" / "loop")
    with pytest.raises(SystemProfileError, match="is a link to a directory"):
        load_system_profile_directory(root)


def test_large_files_are_refused(tmp_path: Path) -> None:
    root = copy_builtin(tmp_path / "custom")
    (root / "files" / "big").write_bytes(b"x" * (MAX_PROFILE_FILE_BYTES + 1))
    with pytest.raises(SystemProfileError, match="larger than"):
        load_system_profile_directory(root)


def test_invalid_file_names_are_refused(tmp_path: Path) -> None:
    root = copy_builtin(tmp_path / "custom")
    (root / "files" / "bad name").write_text("x")
    with pytest.raises(SystemProfileError, match="invalid file name"):
        load_system_profile_directory(root)


@pytest.mark.parametrize(
    ("replace", "message"),
    [
        (("hostname: web01", "hostname: Bad_Host"), "hostname"),
        (("- {name: root,", "- {name: toor,"), "a root account is required"),
        (("motd: |+", "unknown_key: 1\nmotd: |+"), "unknown_key"),
    ],
)
def test_invalid_definitions_are_refused(
    tmp_path: Path, replace: tuple[str, str], message: str
) -> None:
    root = copy_builtin(tmp_path / "custom")
    definition = root / "profile.yaml"
    text = definition.read_text()
    assert replace[0] in text
    definition.write_text(text.replace(replace[0], replace[1], 1))
    with pytest.raises(SystemProfileError, match=message):
        load_system_profile_directory(root)


# Credentials


def test_credential_rules() -> None:
    assert not is_allowed(DEFAULT_CREDENTIALS, "root", "")
    assert is_allowed(DEFAULT_CREDENTIALS, "root", "123456")
    assert not is_allowed(DEFAULT_CREDENTIALS, "admin", "admin")
    rules = (
        CredentialRule(username="*", password="letmein"),
        CredentialRule(username="admin", password="*", allow=False),
        CredentialRule(username="admin", password="admin"),
    )
    assert is_allowed(rules, "admin", "letmein")
    assert not is_allowed(rules, "admin", "admin")
    assert accepts_logins(rules)
    assert not accepts_logins((CredentialRule(username="*", allow=False),))
    assert not accepts_logins(())
