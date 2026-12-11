"""Settings accepted by the RDP honeypot."""

from pydantic import Field

from honeypot.config.models import ResolvedPath
from honeypot.deception.windows import DNS_NAME, NETBIOS_NAME, OS_VERSION, WindowsHostSettings


class RDPSettings(WindowsHostSettings):
    netbios_name: str = Field(default="APPSRV01", pattern=NETBIOS_NAME)
    netbios_domain: str = Field(default="CORP", pattern=NETBIOS_NAME)
    dns_domain: str = Field(default="corp.example.com", pattern=DNS_NAME, max_length=253)
    os_version: str = Field(default="10.0.17763", pattern=OS_VERSION)
    """Windows version in NTLM messages: major, minor and build. The default is Windows
    Server 2019."""
    require_nla: bool = False
    """Refuse clients that do not offer Network Level Authentication (CredSSP), as
    Windows does by default. When false, such clients get as far as sending their
    settings, which shows what they are and whether they probe for BlueKeep."""
    key_directory: ResolvedPath | None = None
    """Where the TLS certificate is kept. Without it a new one is made at every start."""
