# FTP honeypot

The `ftp` plugin is an FTP server that looks like vsftpd. It records every login,
command and transfer, keeps uploaded files in the session's filesystem, and
recognises FTP bounce and `SITE` command attacks. Anonymous users see an empty,
writable directory. Other allowed logins see the whole
[simulated system](../simulated-system.md).

| Property | Value |
|---|---|
| Plugin id | `ftp` |
| Protocol | `ftp` over TCP, default port 2121, plus passive data ports |
| Interaction levels | 2 (credentials are only recorded), 3 (simulated system) |
| Outbound network | none: active mode is refused |
| Events | `authentication.attempt`, `authentication.success`, `command.executed`, `file.uploaded`, `file.downloaded`, `exploit.attempt`, `protocol.violation`, plus the session and connection events |

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `banner` | string | `(vsFTPd 3.0.3)` | Text of the `220` greeting. |
| `credentials` | list of rules | `anonymous` and `ftp` with any password | Which logins succeed. See [credential rules](ssh.md#credential-rules). |
| `max_auth_attempts` | integer | `3` | Failed logins before the connection is closed (1 to 20). |
| `failure_delay_seconds` | number | `2.0` | Pause after a failed login (0 to 10). |
| `anonymous_root` | string | `/srv/ftp` | Directory of the simulated system that anonymous users see as `/`. |
| `passive_ports` | two integers | `[30000, 30009]` | Inclusive range of ports for passive data connections, within 1024 to 65535 and at most 1001 ports wide. |
| `passive_address` | IP address | none | Address announced in `PASV` replies. Defaults to the address the client connected to, which is wrong behind NAT or in a container. |
| `data_timeout_seconds` | number | `30` | Time allowed for the client to open a data connection and for a transfer to finish. |
| `max_upload_bytes` | integer | `8388608` | Largest upload accepted (up to 256 MiB). A larger upload is aborted with `552`; the part received is hashed and recorded with `truncated: true`. |
| `system_profile`, `system_profile_path`, `filesystem_quota_bytes`, `max_new_files` | | | See [simulated system](../simulated-system.md#sessions). |

## Behaviour

- **Logins.** Every `USER`/`PASS` pair is recorded with method `password`. Usernames
  `anonymous` and `ftp` are anonymous: they are kept inside `anonymous_root` and
  cannot leave it with `..`. Other users start in their home directory and see the
  simulated system with that account's permissions.
- **Commands.** Every command except `PASS` is recorded as a `command.executed`
  event. Most commands require a login, as on vsftpd. Supported:
  - session: `USER`, `PASS`, `QUIT`, `SYST`, `FEAT`, `HELP`, `NOOP`, `OPTS`, `STAT`,
  - directories: `PWD`, `CWD`, `CDUP`, `MKD`, `RMD`,
  - files: `LIST`, `NLST`, `RETR`, `STOR`, `APPE`, `STOU`, `SIZE`, `MDTM`, `DELE`,
    `RNFR`, `RNTO`,
  - transfer settings: `TYPE`, `MODE`, `STRU`, `REST`, `ABOR`, `ALLO`.
- **Passive mode only.** `PASV` and `EPSV` open a listener on a free port of
  `passive_ports`. It accepts a single connection, only from the client's address,
  and stops listening afterwards. `PASV` needs an IPv4 address; IPv6 clients use
  `EPSV`.
- **Active mode is refused.** `PORT` and `EPRT` are answered with
  `500 Illegal PORT command.`, because the honeypot never opens connections. A
  `PORT` or `EPRT` naming a host other than the client is an FTP bounce attempt
  and is recorded as an `exploit.attempt` with rule `ftp-port-third-party`.
- **Uploads** (`STOR`, `APPE`, `STOU`) are recorded as `file.uploaded` with the
  virtual `filename`, `size` and `sha256`, and kept in the session's filesystem so
  they can be listed and downloaded again. `APPE` appends to an existing file.
- **Downloads** (`RETR`) are recorded as `file.downloaded`.
- **`SITE` commands** are refused. `SITE CPFR`/`CPTO` (the ProFTPD mod_copy
  vulnerability, CVE-2015-3306) and `SITE EXEC` are recorded as `exploit.attempt`
  with rules `ftp-site-cpfr-cpto` and `ftp-site-exec`.
- **Long lines.** A command line longer than 4096 bytes closes the connection with
  a `protocol.violation` of reason `line_too_long`.

## Deployment

Publish the passive port range as well as the control port, and set
`passive_address` to the address clients reach the sensor on whenever it differs
from the address the process sees, as it does behind NAT or in a container. Without
it, passive transfers announce the wrong address and fail, though logins and
commands are still recorded.
