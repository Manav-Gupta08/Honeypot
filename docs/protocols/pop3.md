# POP3 honeypot

The `pop3` plugin is a POP3 server that looks like Dovecot. It records every login
and command. A login that the credential rules accept opens a mailbox of decoy
messages, and each message the client reads is recorded.

| Property | Value |
|---|---|
| Plugin id | `pop3` |
| Protocol | `pop3` over TCP, default port 2110 |
| Interaction levels | 2 |
| Outbound network | none |
| Events | `authentication.attempt`, `authentication.success`, `command.executed`, `file.downloaded`, `exploit.attempt`, `protocol.violation`, plus the session and connection events |

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `banner` | string | `Dovecot ready.` | Text after `+OK` in the greeting. |
| `credentials` | list of rules | none | Which logins succeed. See [credential rules](ssh.md#credential-rules). With no allow rule, every login fails and credentials are only recorded. |
| `max_auth_attempts` | integer | `3` | Failed logins before the connection is closed (1 to 20). |
| `failure_delay_seconds` | number | `2.0` | Pause after a failed login (0 to 10). |
| `hostname` | string | `mail.example.com` | Name of the generated TLS certificate and in message identifiers. |
| `domain` | string | `example.com` | Domain of the address a message is addressed to. |
| `messages` | list | three short office messages | The messages in every mailbox. Each has `sender`, `subject`, `body` and `age_days`; see [decoy messages](#decoy-messages). |
| `max_errors` | integer | `10` | Refused commands before the connection is closed (1 to 100). |
| `tls` | boolean | `true` | Offer `STLS` with a generated certificate. |
| `key_directory` | path | none | Where the certificate is kept. Without it a new one is made at every start. |

TLS from the first byte (port 995) is configured on the listen entry with
`tls.certificate` and `tls.private_key`. See [configuration](../configuration.md#listen).

## Behaviour

- **Logins.** `USER` followed by `PASS` is recorded with method `password`, and
  `AUTH PLAIN` and `AUTH LOGIN` with method `plain` and `login`. A `USER` that is not
  followed by `PASS` records the command but no login. After `max_auth_attempts`
  failures the last reply is `-ERR [AUTH] Authentication failed. Too many failures.`
  and the connection is closed.
- **Commands.** `USER`, `PASS`, `AUTH`, `STLS`, `CAPA`, `NOOP` and `QUIT` before and
  after login where the protocol allows, and `STAT`, `LIST`, `UIDL`, `RETR`, `TOP`,
  `DELE` and `RSET` after login. Each is recorded as a `command.executed` event with
  the line as sent, except that `PASS` is recorded as `PASS` and `AUTH` as `AUTH`
  and its mechanism, because the credentials are recorded as a login.
- **Mailbox.** After a login the client sees the decoy messages, built for that
  connection with dates relative to the login and addressed to the username. The
  mailbox is a copy for this connection: `DELE` only marks a message, `RSET` unmarks
  it, and nothing is kept after the connection ends. A message marked as deleted
  disappears from `STAT`, `LIST` and `UIDL` and cannot be read.
- **Reading.** Every `RETR` is recorded as a `file.downloaded` event with the
  filename `message-<n>.eml`, the size and `sha256` of the message as sent, and the
  content type `message/rfc822`. `TOP` is not recorded as a download.
- **STLS.** After `+OK Begin TLS negotiation now.` the connection switches to TLS and
  the client logs in again over it. A failed handshake is recorded as a
  `protocol.violation` with reason `tls_handshake_failed`. `STLS` is only offered
  before login and while TLS is not active.
- **Errors.** An unknown command is recorded as a `protocol.violation` with reason
  `unknown_command`. Unknown commands, commands in the wrong state and invalid
  arguments are refused with `-ERR` and counted; after `max_errors` of them the
  connection is closed. A line longer than 2048 bytes closes the connection with a
  `protocol.violation` of reason `line_too_long`.

## Decoy messages

Every message has a `sender` and `subject` of printable ASCII (at most 200
characters, so a header cannot be injected through them), a `body` of at most 65536
characters, and `age_days`, how long before the login it appears to have arrived
(0 to 3650). Line endings in the body are converted to `CRLF`. The default messages
are an announcement from IT support, an overdue invoice notice and a maintenance
notice. They contain no credentials.

## Events

| Rule id | Event | Meaning |
|---|---|---|
| `pop3-stls-injection` | `exploit.attempt`, category `protocol_abuse`, confidence high | Bytes arrived in the same packet as `STLS` (CVE-2011-0411). They are dropped, never executed. |

## Safety

- Nothing is sent, forwarded or written outside the connection's memory. Messages
  are built from the configuration, never from client input.
- Each reply is bounded: at most 100 messages of at most 65536 characters each.
