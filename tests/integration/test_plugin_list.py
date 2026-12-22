"""The built-in plugins that the command line lists."""

import pytest

from honeypot.cli import EXIT_OK, main


def test_plugins_list(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["plugins", "list"]) == EXIT_OK
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].split() == ["ID", "VERSION", "CATEGORY", "PROTOCOLS", "LEVELS", "NAME"]
    rows = {line.split()[0]: line for line in lines[1:]}
    assert sorted(rows) == [
        "bacnet",
        "cloud-metadata",
        "coap",
        "device-web",
        "dns",
        "docker",
        "elasticsearch",
        "ftp",
        "http",
        "imap",
        "kubernetes",
        "modbus",
        "mongodb",
        "mqtt",
        "mysql",
        "pop3",
        "postgresql",
        "rdp",
        "redis",
        "s3",
        "s7comm",
        "smb",
        "smtp",
        "ssh",
        "telnet",
        "upnp",
        "vnc",
    ]
    assert "http/tcp:8080" in rows["http"]
    assert "postgresql/tcp:5432" in rows["postgresql"]
    assert "dns/udp:5053, dns/tcp:5053" in rows["dns"]
    assert "ssdp/udp:1900, upnp/tcp:5000" in rows["upnp"]
    assert "http/tcp:8088" in rows["device-web"]
    assert "modbus/tcp:5020" in rows["modbus"]
    assert "s7comm/tcp:10102" in rows["s7comm"]
    assert "bacnet/udp:47808" in rows["bacnet"]
    assert "http/tcp:8169" in rows["cloud-metadata"]
    assert "s3/tcp:9000" in rows["s3"]
    assert "docker/tcp:2375" in rows["docker"]
    assert "kubernetes/tcp:6443, kubelet/tcp:10250" in rows["kubernetes"]
