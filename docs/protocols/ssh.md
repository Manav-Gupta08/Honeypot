# SSH honeypot

The `ssh` plugin is an SSH-2 server that looks like OpenSSH on Ubuntu. It records
the client software, every password and public key offered, and port forwarding
requests. Logins that the credential rules allow get a shell on the
[simulated system](../simulated-system.md). Files sent with `scp`, SFTP or as the input of a
command are hashed, recorded and kept in the session's filesystem.

| Property | Value |
|---|---|
| Plugin id | `ssh` |
| Protocol | `ssh` over TCP, default port 2222 |
| Interaction levels | 2 (credentials are only recorded), 3 (simulated system) |
| Outbound network | none |
| Events | `client.identified`, `authentication.attempt`, `authentication.success`, `command.executed`, `file.uploaded`, `file.downloaded`, `service.enumerated`, `protocol.violation`, plus the session and connection events |

The level is 3 when any credential rule allows a login and 2 otherwise.

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `credentials` | list of rules | see below | Which logins succeed. |
| `max_auth_attempts` | integer | `3` | Failed passwords on one connection before it is closed (1 to 20). |
| `failure_delay_seconds` | number | `2.0` | Pause after a failed password, as `sshd` makes (0 to 10). |
| `login_timeout_seconds` | number | `120` | Time allowed for key exchange and authentication. |
| `server_version` | string | `OpenSSH_8.2p1 Ubuntu-4ubuntu0.11` | Sent after `SSH-2.0-`. Software version without spaces or `-`, optionally followed by a space and a comment. |
| `host_key_types` | list | `[rsa, ecdsa, ed25519]` | Host keys to offer: `rsa` (3072 bits), `ecdsa` (P-256), `ed25519`. |
| `host_key_directory` | path | none | Where host keys are kept. Without it, new keys are generated at every start, which returning clients notice. |
| `banner` | string | none | Text sent before authentication. |
| `max_upload_bytes` | integer | `8388608` | Bytes kept of one file sent with `scp` or as input of a command, and of all files open at once over SFTP (up to 256 MiB). |
| `system_profile`, `system_profile_path`, `filesystem_quota_bytes`, `max_new_files` | | | See [simulated system](../simulated-system.md#sessions). |

### Credential rules

`credentials` is a list of rules, checked in order. The first rule whose `username`
and `password` match decides; `*` matches anything. A login that matches no rule is
refused.

```yaml
credentials:
  - {username: root, password: "", allow: false}   # empty password fails
  - {username: root, password: "*", allow: true}    # any other password works
```

This is the default. An empty list, or a list without an allow rule, records
credentials without ever accepting a login. The same rules apply to the Telnet and
FTP honeypots.

### Host keys

With `host_key_directory`, keys are read from `ssh_host_<type>_key` files in
OpenSSH format, or generated and written there with mode `0600` on first start. The
directory is created with mode `0700`. Keep it out of any directory an attacker could
reach through a decoy service.

## Protocol behaviour

- **Identification.** The server sends `SSH-2.0-` and `server_version`. It offers
  the key exchange, cipher, MAC and host key algorithms of OpenSSH 8.2, in the same
  order, leaving out the few the SSH library does not implement.
- **Client software.** The client's version line is recorded as a
  `client.identified` event, for example `{"software": "libssh_0.9.6", "detail":
  "SSH-2.0-libssh_0.9.6"}`. The event is tagged `client:<name>`, for example
  `client:libssh`, `client:openssh` or `client:go`.
- **Passwords.** Every password is recorded. A refused one is answered after
  `failure_delay_seconds`. After `max_auth_attempts` failures the server
  disconnects with "Too many authentication failures".
- **Public keys.** Each offered key is recorded once per connection with method
  `publickey` and its SHA256 `key_fingerprint`, then refused. After 32 distinct keys
  the server disconnects.
- **Keyboard-interactive** authentication is not offered.
- **Port forwarding.** Requests to open connections through the server
  (`direct-tcpip`, as `ssh -L` or `ssh -D` send) and to listen on the server
  (`tcpip-forward`, as `ssh -R` sends) are refused. Each is recorded as a
  `service.enumerated` event with category `proxy`, rule `ssh-direct-tcpip` or
  `ssh-tcpip-forward`, the requested address as `resource`, and the tag
  `ssh:forwarding`.
- **Non-SSH clients.** Anything that is not SSH, such as an HTTP request, gets a
  `protocol.violation` event with reason `ssh_protocol_error`.

## Sessions

- **Interactive shell** (`ssh host`). The client gets the profile's login message
  and a bash prompt such as `root@web01:~#`. Echo follows the shell: it is off while
  a password is typed at a `passwd` prompt. Ctrl-C cancels the current prompt.
- **Commands** (`ssh host 'uname -a'`). The command runs and its exit status is
  returned. Errors are written as non-interactive bash writes them, for example
  `bash: line 1: nosuchtool: command not found`.
- **Shell without a terminal** (`ssh host < script`). Each line runs as it arrives.
- **scp uploads** (`scp -O file host:/tmp/`, or `scp` before OpenSSH 9). The server acts as
  the receiving end of scp. The command is recorded with the tag `command:upload`. Each file
  is recorded as a `file.uploaded` event tagged `ssh:scp`, with `filename`, `size` and
  `sha256`. A file within `max_upload_bytes` is kept in the session's filesystem, so it can
  be listed, hashed or run afterwards. At most 100 files and 16 directory levels are
  accepted per transfer. Uploads count towards the instance's `limits.max_bytes_per_session`
  (default 4 MiB), which ends the connection when it is reached: raise it to receive larger
  files.
- **SFTP** (`sftp host`, and `scp` in current versions of OpenSSH). Clients see the
  simulated filesystem and can list, read, write, rename and delete in it, create
  directories and links, and change modes and times. Files are recorded as `file.uploaded`
  when they are closed and as `file.downloaded` when they are first read. Listing, renaming,
  deleting, linking and changing modes are recorded as `command.executed`, written like the
  shell command that does the same. All these events carry the tag `ssh:sftp`. At most 100
  files can be open at once.
- **Input for commands** (`ssh host 'cat > /tmp/x' < x`). If a command reads its input, the
  server waits for the client to send it, up to the limits of the connection, and passes it
  on. If the command writes it to a file unchanged, it is recorded with that file. Otherwise
  it is recorded as a `file.uploaded` event tagged `ssh:input` without a file name, for
  example a script sent to `sh` or an archive sent to `tar`, which the shell does not
  unpack.
- **Files written by commands** are recorded at the end of the connection. See [files that
  commands write](../simulated-system.md#files-that-commands-write).
- **Other subsystems** are refused with "subsystem request failed".

All channels of one connection share one copy of the filesystem.

The variables `SSH_CLIENT`, `SSH_CONNECTION` and, for terminals, `SSH_TTY` are set
in the shell, as `sshd` sets them.

## Dependency

The protocol is implemented with [asyncssh](https://github.com/ronf/asyncssh),
which runs on the connection that the platform's TCP listener accepted. Admission
control, idle timeout, byte limits and session events therefore work as for every
other plugin.
