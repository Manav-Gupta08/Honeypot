# Device web interface honeypot

The `device-web` plugin is the web interface of a router, an IP camera or a NAS. It
accepts the default passwords such devices ship with and shows pages whose settings
an attacker can read and change. It also recognises exploits of well-known device
flaws. Injected commands run in the [simulated shell](../simulated-system.md) of an
embedded Linux system, so an attacker sees their output while nothing reaches the
host.

| Property | Value |
|---|---|
| Plugin id | `device-web` |
| Protocol | `http` over TCP, default port 8088 |
| Interaction levels | 2 (`vulnerable: false`), 3 (injected commands run in the simulated system) |
| Outbound network | none |
| Events | `request.received`, `authentication.attempt`, `authentication.success`, `command.executed`, `exploit.attempt`, `service.enumerated`, `file.uploaded`, `file.downloaded`, `protocol.violation`, plus the session and connection events |

The [`router` profile](http.md) of the HTTP honeypot is simpler: it asks for a
password on every path and accepts none. Use this plugin to see what attackers do
after they get in.

```yaml
- plugin: device-web
  name: camera
  listen:
    - {host: 0.0.0.0, port: 8088}
  settings:
    device: camera
    product_name: Outdoor Camera
```

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `device` | string | `router` | `router`, `camera` or `nas`. See [devices](#devices). |
| `product_name` | string or null | `null` | Name on every page. Null uses `Wireless Router`, `IP Camera` or `Network Storage`. |
| `server` | string or null | `null` | The `Server` header. Null uses `httpd`, `App-webs/` or `lighttpd/1.4.35`. |
| `external_address` | IPv4 address | `203.0.113.24` | The internet address the router shows. |
| `credentials` | list of rules | see below | Which logins succeed. See [credential rules](ssh.md#credential-rules). |
| `failure_delay_seconds` | number | `1.0` | Pause after a failed login (0 to 10). |
| `vulnerable` | boolean | `true` | Whether injected commands run in the simulated shell. When false, they are recognised and refused. |
| `session_timeout_seconds` | number | `600` | How long a login through the login page lasts without requests (1 to 86400). |
| `system_profile`, `system_profile_path` | | `embedded-linux` | The [simulated system](../simulated-system.md) behind the device. |
| `filesystem_quota_bytes` | integer | `1048576` | Most bytes one source address may write to its copy of the filesystem (up to 256 MiB). |
| `max_new_files` | integer | `500` | Most files and directories one source address may create (up to 100000). |
| `max_tracked_sources` | integer | `128` | Source addresses whose logins and changes are remembered (1 to 10000). The least recently seen one is forgotten first. |
| `max_header_bytes` | integer | `16384` | Largest request head (1024 to 262144). |
| `max_body_bytes` | integer | `1048576` | Largest request body read (1024 to 16777216). A larger upload is recorded up to this size. |
| `body_preview_bytes` | integer | `2048` | Body bytes kept in `request.received` events (up to 16384). |
| `max_requests_per_connection` | integer | `100` | Requests served on one connection (1 to 10000). |
| `keep_alive` | boolean | `true` | Allow several requests on one connection. |

The two text settings hold 1 to 100 printable ASCII characters. By default the user
`admin` can log in with the password `admin`, `password`, `1234`, `12345` or
`123456`. An empty list of credentials refuses every login.

## Devices

| Device | Login | Pages |
|---|---|---|
| `router` | Login page | Status, Wireless, Internet (connection, DNS servers, remote management), Diagnostics (ping), Administration |
| `camera` | HTTP Basic | Live view, Network, Recording (upload by FTP, with a test), Users, System |
| `nas` | Login page | Overview, Shared folders, Users, Network (with a ping), Administration |

The last page of each device can change the password, take a firmware file, restore
or download the configuration, and restart the device. The names are generic; set
`product_name` and `server` to imitate a certain product.

With a built-in system profile, the simulated system has the name and address of the
device: `gateway` at 192.168.1.1, `ipcam` at 192.168.1.64 or `nas` at 192.168.1.20. A
profile of your own keeps the name and address it defines. The pages take their
system information from the profile.

The camera's picture, `/snapshot.jpg`, is a grey corridor drawn when the honeypot
starts. It shows no real place.

## Behaviour

### Logins

- **Login page.** The router and the NAS show it on `/`. A correct login gets a
  session cookie, which works only from the address that logged in. Pages lead back to
  the login page without it. At most 8 logins are remembered for each address.
- **HTTP Basic.** The camera asks for it on every path. An accepted login is recorded
  once for each connection, however many requests repeat it. The other two devices
  record Basic credentials and ignore them.
- **Failed logins** are answered after `failure_delay_seconds`.

### Changes

What an attacker changes is kept in memory for their source address, across
connections, and no other address sees it:

- saved settings appear on the pages and in the downloaded configuration,
- a changed password replaces the configured logins of that user, and an added user
  can log in, for up to 8 users,
- firmware and configuration files are recorded and always refused as damaged,
- a restart ends every login and discards the files that commands created. Settings
  and users stay.

The configuration, `/config.bin`, is text with the settings, including decoy
passwords, and the users whose passwords the credential rules or the attacker set.

### Commands

The ping pages put the entered address into the command line `ping -c 4 ADDRESS`
without checking it, as many devices do. The line runs in the simulated shell as
root, and the page shows its output. With `vulnerable: false`, an address with shell
syntax is refused as not valid.

The commands of one source address share a filesystem. A file a command
writes to `/www` is served by the web interface, without a login, because exploits
often check their success that way.

### Known exploits

These requests are recognised on every device. The device in the last column runs the
injected command and answers with status 200. The others treat the request like any
other: the router and the NAS do not know the page, and the camera asks for a login.

| Rule id | Flaw | Path | Vulnerable device |
|---|---|---|---|
| `device-gpon-ping` | Dasan GPON routers, CVE-2018-10561 and CVE-2018-10562 | `/GponForm/diag_Form` | `router` |
| `device-netgear-syscmd` | Netgear DGN routers, CVE-2024-12847 | `/setup.cgi` | `router` |
| `device-dlink-hnap` | D-Link routers, CVE-2015-2051 | `/HNAP1/`, in the `SOAPAction` header | `router` |
| `device-linksys-ttcp` | Linksys routers (TheMoon worm), CVE-2025-34037 | `/tmUnblock.cgi`, `/hndUnblock.cgi` | `router` |
| `device-tplink-locale` | TP-Link Archer AX21, CVE-2023-1389 | `/cgi-bin/luci/;stok=/locale` | `router` |
| `device-boaform-ping` | GPON routers with the Boa web server, such as CVE-2020-8958 and CVE-2025-34049 | `/boaform/admin/formPing`, `formTracert` | `router` |
| `device-zyxel-log` | Zyxel P660HN routers, CVE-2017-18368 | `/cgi-bin/ViewLog.asp` | `router` |
| `device-hikvision-language` | Hikvision cameras, CVE-2021-36260 | `/SDK/webLanguage` | `camera` |
| `device-mvpower-shell` | MVPower video recorders (JAWS), CVE-2016-20016 | `/shell` | `camera` |
| `device-vacron-board` | Vacron video recorders, CVE-2025-34043 | `/board.cgi` | `camera` |
| `device-avtech-brightness` | AVTECH cameras, CVE-2024-7029 | `/cgi-bin/supervisor/Factory.cgi` | `camera` |
| `device-dlink-nas-sharing` | D-Link NAS devices, CVE-2024-3272 and CVE-2024-3273 | `/cgi-bin/nas_sharing.cgi` | `nas` |
| `device-zyxel-nas-login` | Zyxel NAS devices, CVE-2020-9054 | `/cgi-bin/weblogin.cgi` | `nas` |

Flaws that show the output of a command on the real device do so here, as plain
text. The others answer `OK`. The command line around the injected text is
simplified, and the answers are not copies of the real devices' answers.

The login bypass of Hikvision cameras (CVE-2017-7921), an `auth` parameter with the
base64 text of `admin:` and any password, is recognised on every device and works on the
camera unless `vulnerable` is false. With it, `/Security/users`,
`/onvif-http/snapshot` and `/System/configurationFile` give the user list, the picture
and the configuration.

## Events

Every request is recorded as a `request.received` event, and all the detection rules of [the
HTTP honeypot](http.md#detection-rules) apply. A command line that ran is a
`command.executed` event with [command tags](../simulated-system.md#command-tags). The
method of a login is `form` or `http-basic`. Every uploaded file is recorded with its hash,
and so are [files that commands write](../simulated-system.md#files-that-commands-write).

These rules are added, besides the ones for known exploits, which have the category
`command_injection` and high confidence:

| Rule id | Event | Meaning |
|---|---|---|
| `device-hikvision-bypass` | `exploit.attempt`, category `authentication_bypass`, confidence high | The login bypass of Hikvision cameras. |
| `device-command-injection` | `exploit.attempt`, category `command_injection`, confidence high | Shell syntax in a field of one of the device's own forms, password fields excepted. |
| `device-dns-change` | `exploit.attempt`, category `configuration_change`, confidence high | A request with a parameter named like a DNS server and an IPv4 address the device does not use yet. It counts on every path, as each router model has its own page. |
| `device-settings-change` | `exploit.attempt`, category `configuration_change`, confidence medium | A form that changed settings. The evidence lists the new values. |
| `device-password-change` | `exploit.attempt`, category `account_manipulation`, confidence high | An attempt to change a password. The evidence holds the new one. |
| `device-user-add` | `exploit.attempt`, category `account_manipulation`, confidence high | An attempt to add a user. The evidence holds the password. |
| `device-firmware-upload` | `exploit.attempt`, category `firmware_tampering`, confidence high | A firmware upload. |
| `device-config-upload` | `exploit.attempt`, category `configuration_change`, confidence high | A configuration upload. |
| `device-reboot` | `exploit.attempt`, category `device_control`, confidence medium | A restart. |
| `device-config-download` | `service.enumerated`, category `device_information` | The configuration was downloaded, which is also recorded as `file.downloaded`. |
| `device-user-list` | `service.enumerated`, category `device_information` | The camera's user list was read. |

One request may match both one of these rules and an HTTP rule.

## Client compatibility

nmap shows the title and the server of the login pages and reports the NAS as
`lighttpd 1.4.35`. Its `http-form-brute` script finds the NAS's login form and the
default password.

## Safety

- Commands run in the simulated shell, a set of Python functions on an in-memory
  filesystem. No process is started, and `ping`, `wget`, `tftp` and the others contact
  nobody.
- Uploaded files are hashed, and stored only by the [malware
  collection](../malware-collection.md) if it is enabled. Files that commands write stay in
  memory, within `filesystem_quota_bytes`.
- Values an attacker saves are cut to 256 characters and escaped on every page.
- At most `max_tracked_sources` addresses are remembered, with at most 8 logins, 8
  users and the device's own settings each.

## Limitations

- One device answers for the flaws of several makers, which a careful attacker can
  notice.
- Devices with the same settings look alike to a scanner that compares sensors. Set
  `product_name` and `server` to vary them.
- There is no video stream and no RTSP, ONVIF or TR-069 service.
