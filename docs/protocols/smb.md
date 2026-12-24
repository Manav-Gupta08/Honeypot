# SMB honeypot

The `smb` plugin is a file server that looks like Windows Server 2008 R2 with SMB1
turned off. It speaks SMB 2.0.2 and 2.1. It records every login with the client's
NTLM answer in the format password crackers read. Logins that the credential rules
accept can browse decoy shares, read and upload files, and list shares over RPC.
Every file operation, named pipe and RPC interface is recorded.

| Property | Value |
|---|---|
| Plugin id | `smb` |
| Protocols | `smb` over TCP, default port 2445 (normally 445); `netbios-ssn` over TCP, default port 2139 (normally 139) |
| Interaction levels | 2 |
| Outbound network | none |
| Events | `authentication.attempt`, `authentication.success`, `client.identified`, `command.executed`, `file.downloaded`, `file.uploaded`, `service.enumerated`, `exploit.attempt`, `protocol.violation`, plus the session and connection events |

Both are served the same way. Clients on port 139 first send a NetBIOS session
request, which is accepted on either port. A listen entry without a `protocol` serves
both protocols, so give each entry its protocol:

```yaml
- plugin: smb
  listen:
    - {host: 0.0.0.0, port: 2445, protocol: smb}
    - {host: 0.0.0.0, port: 2139, protocol: netbios-ssn}
  settings:
    credentials:
      - {username: "*", password: "*", allow: true}
```

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `credentials` | list of rules | none | Which logins succeed. See [credential rules](ssh.md#credential-rules) and [logins](#logins). With no allow rule, every login fails and credentials are only recorded. |
| `max_auth_attempts` | integer | `10` | Failed logins before the connection is closed (1 to 100). |
| `failure_delay_seconds` | number | `0` | Pause before a failed login is answered (0 to 10). |
| `allow_anonymous` | boolean | `true` | Accept anonymous logins (null sessions). They can only connect to `IPC$`. |
| `netbios_name` | string | `FILESRV01` | Computer name: 1 to 15 letters, digits and hyphens, starting with a letter or digit. |
| `netbios_domain` | string | `CORP` | NetBIOS domain name, with the same rules. |
| `dns_domain` | string | `corp.example.com` | DNS domain. The computer's DNS name is `<netbios_name>.<dns_domain>`, in lower case. |
| `os_version` | string | `6.1.7601` | Windows version in NTLM messages: major and minor (0 to 255) and build (0 to 65535). |
| `shares` | list | see [shares](#shares) | The shares besides `IPC$`, at most 64. Replaces the default list. |
| `max_upload_bytes` | integer | `16777216` | Bytes one connection may add to files (0 to 268435456). Further writes are answered `STATUS_DISK_FULL`. Everything a client sends also counts towards the instance's `limits.max_bytes_per_session` (default 4 MiB), which ends the connection when it is reached: raise it to receive larger files. |
| `max_files` | integer | `1000` | Files and directories one connection may create (0 to 100000). |

### Shares

Each share has these keys:

| Key | Type | Default | Description |
|---|---|---|---|
| `name` | string | required | 1 to 79 letters, digits, spaces, `.`, `_` and `-`, starting with a letter or digit, with an optional `$` at the end. Names are unique, ignoring case. `IPC$` is always present and cannot be configured. |
| `remark` | string | empty | Description shown in share lists, at most 256 characters. |
| `writable` | boolean | `false` | Whether logged-in clients may create, change, rename and delete files. |
| `directories` | list of paths | none | Empty directories, at most 1000. |
| `files` | mapping | none | Paths and their text content, at most 1000. Content is at most 65536 characters and is served as UTF-8. |

Paths may use `/` or `\`. Each part is at most 255 characters, without `..`, a
trailing space or dot, control characters or any of `\ / : * ? " < > |`, and a path
has at most 32 parts. Directories in a file's path are created as needed.

The default shares are:

| Share | Remark | Writable | Content |
|---|---|---|---|
| `ADMIN$` | Remote Admin | yes | `System32`, `Temp` |
| `C$` | Default share | yes | `Program Files`, `Users`, `Windows`, `Windows\Temp` |
| `Public` | | yes | `readme.txt`, `Scans` |
| `Finance` | Finance department | no | `Budget\budget-draft.csv`, `Invoices\README.txt` |

Each connection gets its own copy of every share. What a client creates, changes or
deletes lasts until the connection ends.

## Behaviour

- **Negotiation.** The server picks SMB 2.1 when the client offers it, or else 2.0.2.
  A client that offers neither, such as one that offers only SMB 3, is answered
  `STATUS_NOT_SUPPORTED` and disconnected. Capabilities and sizes are those of
  Windows Server 2008 R2: DFS with a 64 KiB maximum transfer for 2.0.2, and DFS,
  leasing and multi-credit requests with 1 MiB for 2.1. Signing is enabled but not
  required. The reported boot time is 23 days before the honeypot started, and the
  server GUID is new at every start.
- **SMB1.** An SMB1 negotiate that offers `SMB 2.???` or `SMB 2.002` is answered in
  SMB2, as Windows does. One that offers only SMB1 dialects is recorded as a command
  and then as a `protocol.violation` with reason `smb1_not_supported`, and the
  connection is closed, as by a server with SMB1 turned off. Any other SMB1 message
  is recorded with the same reason and closes the connection.
- **NetBIOS.** A session request is accepted on either port. Keep-alives are ignored.
- **Logins.** Only NTLM is offered, inside SPNEGO or on its own; Kerberos is not. A
  client whose first token is for Kerberos, but that lists NTLM, is asked to use NTLM
  instead. The challenge names the configured domain, computer and DNS names and
  Windows version. See [logins](#logins).
- **Shares.** `TREE_CONNECT` to `IPC$` or a configured share succeeds, whatever host
  the path names; other names are answered `STATUS_BAD_NETWORK_NAME`. An anonymous
  session gets `STATUS_ACCESS_DENIED` for every configured share. Read-only shares
  grant read access only.
- **Files.** Files and directories can be opened, created, overwritten, read,
  written, truncated, renamed and deleted (on close, or through disposition
  information), within the limits below. Directory listings support the
  information classes Windows clients and common tools use, with `*` and `?`
  wildcards. File and file system information is answered as NTFS on a 100 GiB
  volume. Reading security descriptors is refused with `STATUS_ACCESS_DENIED`, and so
  is any request that would change a read-only share.
- **Named pipes.** On `IPC$` the pipes `srvsvc`, `wkssvc`, `samr`, `lsarpc`,
  `svcctl`, `atsvc`, `winreg`, `netlogon`, `spoolss`, `epmapper`, `browser`,
  `netdfs` and `eventlog` can be opened; others are answered
  `STATUS_OBJECT_NAME_NOT_FOUND`. Anonymous sessions can open them too, which Windows
  normally restricts, so that their reconnaissance is recorded.
- **RPC.** DCE/RPC requests are read from pipe writes and transactions, and
  fragmented requests are reassembled. Only the server service (`srvsvc`) is served:
  `NetrShareEnum` at levels 0 and 1, `NetrShareGetInfo` at levels 0 and 1, and
  `NetrServerGetInfo` at levels 100 and 101. Other levels are refused with
  `ERROR_ACCESS_DENIED` or `ERROR_INVALID_LEVEL`, and other operations with a fault.
  Binds to every other interface are recorded and refused. Share lists include the
  `$` shares, as on Windows: clients such as Explorer hide them.
- **Other requests.** `ECHO`, `FLUSH` and `LOCK` succeed, and `CANCEL` is accepted
  without a reply. DFS referral
  requests are answered `STATUS_NOT_FOUND`. Other `IOCTL` codes and other commands,
  such as `CHANGE_NOTIFY` and `OPLOCK_BREAK`, are answered `STATUS_NOT_SUPPORTED`.
  The server never signs or encrypts.

### Logins

Each `AUTHENTICATE` message is recorded as an `authentication.attempt` event:

- `method` is `ntlmv2`, `ntlmv1` or `anonymous`.
- `username`, `domain` and `workstation` are the names the client sent.
- `credential_hash` is the answer in the format of hashcat mode 5600 (NTLMv2) or
  5500 (NTLMv1): `user::domain:challenge:proof:blob` or
  `user::domain:lm:nt:challenge`. It is null for anonymous logins, for answers longer
  than 2048 bytes and for answers of no valid length. Colons are removed from the
  username and domain.
- `password` is set when an NTLMv2 answer was computed from one of the candidate
  passwords: the passwords of the credential rules for that username, common
  passwords and the username itself, as for the [database
  honeypots](../events.md#database-logins). Otherwise it is null, and only a rule
  whose password is `*` can accept the login. NTLMv1 answers are never checked.

An accepted login becomes a guest session; an anonymous one a null session, if
`allow_anonymous` is true. A refused login is answered `STATUS_LOGON_FAILURE` after
`failure_delay_seconds`; the failure that reaches `max_auth_attempts` also closes the
connection.

The Windows version a client puts in its NTLM messages is recorded once per
connection as a `client.identified` event with the software `NTLM <version>`, for
example `NTLM 10.0.19041`.

### What is recorded

Every request below is recorded as a `command.executed` event. For file operations,
`working_directory` is the share name. Paths are written as UNC paths on the
configured computer name, for example `\\FILESRV01\Finance\Budget\budget-draft.csv`.

| Command | When |
|---|---|
| `NEGOTIATE <dialects>` | SMB2 negotiation, with the dialects offered, such as `2.0.2, 2.1, 3.0, 3.0.2, 3.1.1` |
| `NEGOTIATE SMB1 <dialects>` | SMB1 negotiation, with the dialect names offered |
| `TREE_CONNECT <path>` | Connection to a share, with the path as the client sent it |
| `OPEN`, `CREATE` or `OVERWRITE <path>` | A file or directory is opened, created, or opened and emptied |
| `OPEN \PIPE\<name>` | A named pipe is opened |
| `LIST <path>\<pattern>` | A directory listing starts |
| `RENAME <old> -> <new>` | A file or directory is renamed |
| `DELETE <path>` | A file or empty directory is deleted |
| `RPC BIND <interface>` | An RPC interface is requested, by name if known, else by UUID |
| `RPC <interface> <operation>` | An RPC call, by name if served, else as `opnum <n>` |

Reading a file is recorded once per open handle as a `file.downloaded` event, with
the file's UNC path, size and SHA-256. A file that was created or changed is
recorded as a `file.uploaded` event when it is closed, or when its share or the
connection closes, with the size and SHA-256 of its content at that time. Uploaded
content is kept only by the [malware collection](../malware-collection.md).

## Events

| Rule id | Event | Meaning |
|---|---|---|
| `smb-rpc-svcctl` | `exploit.attempt`, category `remote_execution`, confidence medium | Bind to the service control manager, as PsExec and similar tools do to run a program. |
| `smb-rpc-atsvc` | `exploit.attempt`, category `remote_execution`, confidence medium | Bind to the AT scheduler service to run a program. |
| `smb-rpc-taskschd` | `exploit.attempt`, category `remote_execution`, confidence medium | Bind to the task scheduler service to run a program. |
| `smb-rpc-samr`, `smb-rpc-lsarpc` | `service.enumerated`, category `user_enumeration` | Bind to an interface used to list users, groups and domain policy. |
| `smb-rpc-winreg` | `service.enumerated`, category `registry_access` | Bind to the remote registry. |
| `smb-share-enumeration` | `service.enumerated`, category `share_enumeration` | The list of shares was requested with `NetrShareEnum`. The resource is `\\<computer>\IPC$`. |

Each rule is reported at most once per connection.

Protocol violations have these reasons:

| Reason | Meaning |
|---|---|
| `netbios_invalid_type` | The first byte of a message is not a NetBIOS session message, session request or keep-alive. `raw_preview` holds the first four bytes in hex, which often show what the client really speaks, such as `47455420` (`GET `) or `16030100` (a TLS handshake). |
| `smb_message_too_large` | A message is longer than 1 MiB plus 64 KiB. |
| `smb_unknown_protocol` | A message is neither SMB1 nor SMB2. |
| `smb1_not_supported` | An SMB1 message other than a negotiate that offers SMB2. |
| `smb2_malformed_header` | A header is truncated or invalid. The connection is closed. |
| `smb2_malformed_request` | A request is too short for its fields, or a field points outside the message. It is answered `STATUS_INVALID_PARAMETER`. |
| `smb2_compound_too_long` | More than 32 requests in one message. Only the first 32 are answered. |
| `smb_unsupported_mechanism`, `smb_invalid_security_blob`, `smb_unexpected_ntlm_message` | A login token is not NTLM, is malformed, or comes out of order. |
| `dcerpc_invalid` | A pipe received data that is not valid DCE/RPC, or a request larger than 64 KiB. |

`raw_preview` holds at most 64 bytes, in hex.

## Client compatibility

The server never signs and makes every accepted login a guest session, because it
does not know the password and so cannot derive a session key. Recent Windows
versions refuse guest sessions, require signing, or both, by default, and show an
error instead of the shares. Clients that allow both, such as the smbprotocol
Python library with signing and encryption not required, can browse the shares.
Scanners and attack tools still reach the login, and every login is recorded whether
or not the client goes on.

## Safety

- Nothing is written to disk, except by the [malware collection](../malware-collection.md)
  if it is enabled, or sent anywhere. Share contents come from the configuration, and
  changes stay in the connection's memory within `max_upload_bytes`, `max_files` and
  `limits.max_bytes_per_session`. Deleting a file returns its bytes to the budget but not
  its file count.
- RPC binds are recorded and refused, except for the server service, which only
  answers from the configured share list. Nothing is ever executed.
- Every length and offset in a message is checked before it is used. Messages are
  at most 1 MiB plus 64 KiB, RPC requests at most 64 KiB, and at most 32 requests are
  compounded. Responses grant at most 512 credits.
