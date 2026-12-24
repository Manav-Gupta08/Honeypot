# Telnet honeypot

The `telnet` plugin shows a Linux login prompt. It records every username and
password. Logins that the credential rules allow get a shell on the
[simulated system](../simulated-system.md). Telnet is where most IoT botnets look
for weak passwords, so their login and download commands show up here.

| Property | Value |
|---|---|
| Plugin id | `telnet` |
| Protocol | `telnet` over TCP, default port 2323 |
| Interaction levels | 2 (credentials are only recorded), 3 (simulated system) |
| Outbound network | none |
| Events | `authentication.attempt`, `authentication.success`, `command.executed`, `file.uploaded`, plus the session and connection events |

To look like a router or camera instead of a server, set `system_profile:
embedded-linux`.

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `banner` | string | none | Text shown before the first login prompt. Defaults to the profile's `/etc/issue.net`, for example `Ubuntu 20.04.6 LTS`. |
| `credentials` | list of rules | root with any non-empty password | Which logins succeed. See [credential rules](ssh.md#credential-rules). |
| `max_auth_attempts` | integer | `3` | Failed logins before the connection is closed (1 to 20). |
| `failure_delay_seconds` | number | `2.0` | Pause after a failed login (0 to 10). |
| `system_profile`, `system_profile_path`, `filesystem_quota_bytes`, `max_new_files` | | | See [simulated system](../simulated-system.md#sessions). |

## Behaviour

- **Negotiation.** The server offers to echo and to suppress go-ahead, which puts
  clients in character mode. It refuses every other option the client asks for.
  Subnegotiations, such as the terminal type, are read and ignored; a
  subnegotiation that never ends is abandoned after 512 bytes.
- **Login.** The prompt is `<hostname> login: ` followed by `Password: `. The
  password is not echoed. A refused login is answered with `Login incorrect` after
  `failure_delay_seconds`. After `max_auth_attempts` failures the connection is
  closed. Every attempt is recorded with method `password`.
- **Shell.** After a successful login the client gets the profile's login message and a
  prompt such as `root@web01:~#`. Files that its commands write are recorded at the end of
  the connection, see [files that commands
  write](../simulated-system.md#files-that-commands-write).
- **Line editing.** The server echoes what is typed and handles backspace, Ctrl-U
  (erase line), Ctrl-C (cancel the line), Ctrl-D on an empty line (log out), and
  arrow keys, which are ignored. Lines end with CR LF, CR NUL or LF. A line keeps at
  most 4096 bytes.
- **Byte 255** is escaped and unescaped as the protocol requires.
