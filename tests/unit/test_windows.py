from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from honeypot.deception.ntlm import OSVersion
from honeypot.deception.windows import WindowsHostSettings, filetime


def test_identity_follows_windows_case() -> None:
    settings = WindowsHostSettings(
        netbios_name="web01", netbios_domain="acme", dns_domain="ACME.test", os_version="10.0.20348"
    )
    identity = settings.identity()
    assert identity.netbios_domain == "ACME"
    assert identity.netbios_computer == "WEB01"
    assert identity.dns_domain == "acme.test"
    assert identity.dns_computer == "web01.acme.test" == settings.dns_computer
    assert identity.version == OSVersion(10, 0, 20348)


@pytest.mark.parametrize(
    "fields",
    [
        {"os_version": "6.1"},
        {"os_version": "6.1.70000"},
        {"os_version": "300.1.1"},
        {"netbios_name": "NAME-LONGER-THAN-15"},
        {"netbios_name": "BAD NAME"},
        {"dns_domain": "not a domain"},
    ],
)
def test_invalid_settings_are_refused(fields: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        WindowsHostSettings.model_validate(fields)


def test_filetime_counts_from_1601() -> None:
    epoch = datetime(1970, 1, 1, tzinfo=UTC)
    assert filetime(epoch) == 116_444_736_000_000_000
    assert filetime(epoch + timedelta(seconds=1.5)) == 116_444_736_015_000_000
