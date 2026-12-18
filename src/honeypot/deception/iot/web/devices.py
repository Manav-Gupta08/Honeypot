"""The devices: their pages, forms and look, described as data."""

from dataclasses import dataclass
from enum import Enum, auto

from honeypot.deception.iot.web.settings import DeviceKind

BACKUP_PATH = "/config.bin"
LOGIN_PATH = "/login.cgi"
LOGOUT_PATH = "/logout.cgi"


class Action(Enum):
    """What submitting a form does."""

    SAVE = auto()
    PING = auto()
    PASSWORD = auto()
    ADD_USER = auto()
    FIRMWARE = auto()
    RESTORE = auto()
    REBOOT = auto()


@dataclass(frozen=True)
class Field:
    name: str
    label: str
    value: str = ""
    kind: str = "text"
    """An HTML input type, or ``select``."""
    options: tuple[str, ...] = ()


@dataclass(frozen=True)
class Form:
    path: str
    title: str
    submit: str
    action: Action
    fields: tuple[Field, ...] = ()
    target: str = ""
    """For a ping, the field with the host, which reaches the shell unchecked."""


@dataclass(frozen=True)
class Page:
    path: str
    title: str
    rows: tuple[tuple[str, str], ...] = ()
    """Labels and values. ``{placeholders}`` are filled in with facts of the system."""
    forms: tuple[Form, ...] = ()
    image: str = ""
    backup: bool = False
    """Whether the page links to the backup of the configuration."""


@dataclass(frozen=True)
class Device:
    kind: DeviceKind
    product_name: str
    server: str
    basic_realm: str | None
    """Realm of HTTP Basic authentication. ``None`` for a device with a login page."""
    colour: str
    pages: tuple[Page, ...]
    pictures: tuple[str, ...] = ()
    """Paths of the current picture of a camera."""

    @property
    def home(self) -> Page:
        return self.pages[0]

    def page(self, path: str) -> Page | None:
        return next((page for page in self.pages if page.path == path), None)

    def form(self, path: str) -> tuple[Page, Form] | None:
        for page in self.pages:
            for form in page.forms:
                if form.path == path:
                    return page, form
        return None


def _maintenance(user: str) -> tuple[Form, ...]:
    return (
        Form(
            "/password.cgi",
            "Change password",
            "Change",
            Action.PASSWORD,
            (
                Field("username", "User name", user),
                Field("old_password", "Current password", kind="password"),
                Field("new_password", "New password", kind="password"),
                Field("confirm_password", "Confirm new password", kind="password"),
            ),
        ),
        Form(
            "/upgrade.cgi",
            "Firmware upgrade",
            "Upgrade",
            Action.FIRMWARE,
            (Field("firmware", "Firmware file", kind="file"),),
        ),
        Form(
            "/restore.cgi",
            "Restore settings",
            "Restore",
            Action.RESTORE,
            (Field("config", "Backup file", kind="file"),),
        ),
        Form("/reboot.cgi", "Restart", "Restart device", Action.REBOOT),
    )


def _add_user(roles: tuple[str, ...]) -> Form:
    return Form(
        "/adduser.cgi",
        "Add user",
        "Add",
        Action.ADD_USER,
        (
            Field("username", "User name"),
            Field("password", "Password", kind="password"),
            Field("role", "Role", roles[0], "select", roles),
        ),
    )


_SYSTEM_ROWS = (
    ("Host name", "{hostname}"),
    ("Kernel", "{kernel}"),
    ("Processor", "{processor}"),
    ("Memory", "{memory}"),
    ("Running for", "{uptime}"),
)

ROUTER = Device(
    kind=DeviceKind.ROUTER,
    product_name="Wireless Router",
    server="httpd",
    basic_realm=None,
    colour="#1f5f99",
    pages=(
        Page(
            "/status.html",
            "Status",
            (
                ("Internet", "Connected (DHCP)"),
                ("Internet address", "{external_address}"),
                ("LAN address", "{address}"),
                ("MAC address", "{mac}"),
                *_SYSTEM_ROWS,
            ),
        ),
        Page(
            "/wireless.html",
            "Wireless",
            forms=(
                Form(
                    "/wireless.cgi",
                    "Wireless network",
                    "Save",
                    Action.SAVE,
                    (
                        Field("ssid", "Network name (SSID)", "HomeNetwork"),
                        Field(
                            "security",
                            "Security",
                            "WPA2-PSK",
                            "select",
                            ("WPA2-PSK", "WPA-PSK/WPA2-PSK", "None"),
                        ),
                        Field("psk", "Password", "homenetwork24", "password"),
                        Field("channel", "Channel", "Auto", "select", ("Auto", "1", "6", "11")),
                    ),
                ),
            ),
        ),
        Page(
            "/internet.html",
            "Internet",
            forms=(
                Form(
                    "/internet.cgi",
                    "Internet connection",
                    "Save",
                    Action.SAVE,
                    (
                        Field(
                            "wan_type",
                            "Connection type",
                            "DHCP",
                            "select",
                            ("DHCP", "PPPoE", "Static"),
                        ),
                        Field("dns1", "Primary DNS", "{gateway}"),
                        Field("dns2", "Secondary DNS", ""),
                    ),
                ),
                Form(
                    "/remote.cgi",
                    "Remote management",
                    "Save",
                    Action.SAVE,
                    (
                        Field(
                            "remote_web",
                            "Web access from the internet",
                            "Enabled",
                            "select",
                            ("Enabled", "Disabled"),
                        ),
                        Field(
                            "remote_telnet",
                            "Telnet access",
                            "Disabled",
                            "select",
                            ("Enabled", "Disabled"),
                        ),
                    ),
                ),
            ),
        ),
        Page(
            "/diagnostics.html",
            "Diagnostics",
            forms=(
                Form(
                    "/ping.cgi",
                    "Ping",
                    "Start",
                    Action.PING,
                    (Field("host", "IP address or host name"),),
                    target="host",
                ),
            ),
        ),
        Page("/admin.html", "Administration", forms=_maintenance("admin"), backup=True),
    ),
)

CAMERA = Device(
    kind=DeviceKind.CAMERA,
    product_name="IP Camera",
    server="App-webs/",
    basic_realm="IP Camera",
    colour="#333333",
    pictures=("/snapshot.jpg", "/onvif-http/snapshot"),
    pages=(
        Page(
            "/live.html",
            "Live view",
            (("Channel", "Camera 01"), ("Resolution", "640 x 480")),
            image="/snapshot.jpg",
        ),
        Page(
            "/network.html",
            "Network",
            (("MAC address", "{mac}"),),
            forms=(
                Form(
                    "/network.cgi",
                    "Network settings",
                    "Save",
                    Action.SAVE,
                    (
                        Field("ip", "IP address", "{address}"),
                        Field("gateway", "Gateway", "{gateway}"),
                        Field("dns1", "DNS server", "{gateway}"),
                        Field("rtsp_port", "RTSP port", "554"),
                    ),
                ),
            ),
        ),
        Page(
            "/storage.html",
            "Recording",
            forms=(
                Form(
                    "/ftp.cgi",
                    "Upload pictures by FTP",
                    "Save",
                    Action.SAVE,
                    (
                        Field("ftp_server", "FTP server", "192.168.1.20"),
                        Field("ftp_user", "User name", "camera"),
                        Field("ftp_password", "Password", "cam2upload", "password"),
                    ),
                ),
                Form(
                    "/ftptest.cgi",
                    "Test the FTP server",
                    "Test",
                    Action.PING,
                    (Field("server", "FTP server", "192.168.1.20"),),
                    target="server",
                ),
            ),
        ),
        Page(
            "/users.html",
            "Users",
            (("admin", "Administrator"),),
            forms=(_add_user(("Operator", "Administrator", "Viewer")),),
        ),
        Page(
            "/system.html",
            "System",
            _SYSTEM_ROWS,
            forms=_maintenance("admin"),
            backup=True,
        ),
    ),
)

NAS = Device(
    kind=DeviceKind.NAS,
    product_name="Network Storage",
    server="lighttpd/1.4.35",
    basic_realm=None,
    colour="#2e6b4f",
    pages=(
        Page(
            "/overview.html",
            "Overview",
            (
                ("Volume 1", "Healthy (RAID 1), 1.31 TB of 1.79 TB used"),
                ("Disk 1", "Normal, 38 C"),
                ("Disk 2", "Normal, 39 C"),
                ("LAN address", "{address}"),
                *_SYSTEM_ROWS,
            ),
        ),
        Page(
            "/shares.html",
            "Shared folders",
            (
                ("backup", "412.6 GB, read and write: admin"),
                ("documents", "18.2 GB, read and write: admin, office"),
                ("photos", "236.9 GB, read: everyone"),
                ("public", "3.4 GB, read and write: everyone"),
            ),
            forms=(
                Form(
                    "/share.cgi",
                    "Add shared folder",
                    "Add",
                    Action.SAVE,
                    (
                        Field("share_name", "Name"),
                        Field(
                            "access",
                            "Access",
                            "admin",
                            "select",
                            ("admin", "everyone, read only", "everyone"),
                        ),
                    ),
                ),
            ),
        ),
        Page(
            "/users.html",
            "Users",
            (("admin", "Administrator"), ("office", "User")),
            forms=(_add_user(("User", "Administrator")),),
        ),
        Page(
            "/network.html",
            "Network",
            (("MAC address", "{mac}"),),
            forms=(
                Form(
                    "/network.cgi",
                    "Network settings",
                    "Save",
                    Action.SAVE,
                    (
                        Field("ip", "IP address", "{address}"),
                        Field("gateway", "Gateway", "{gateway}"),
                        Field("dns1", "DNS server", "{gateway}"),
                    ),
                ),
                Form(
                    "/ping.cgi",
                    "Test the network",
                    "Start",
                    Action.PING,
                    (Field("host", "IP address or host name", "{gateway}"),),
                    target="host",
                ),
            ),
        ),
        Page("/admin.html", "Administration", forms=_maintenance("admin"), backup=True),
    ),
)

DEVICES = {device.kind: device for device in (ROUTER, CAMERA, NAS)}
