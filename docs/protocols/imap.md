# IMAP honeypot

The `imap` plugin is an IMAP4rev1 server that looks like Dovecot. It records every
login and command. A login that the credential rules accept opens mailboxes of decoy
messages that clients can list, search, read and flag, and each message a client
reads is recorded.

| Property | Value |
|---|---|
| Plugin id | `imap` |
| Protocol | `imap` over TCP, default port 2143 |
| Interaction levels | 2 |
| Outbound network | none |
| Events | `authentication.attempt`, `authentication.success`, `command.executed`, `file.downloaded`, `exploit.attempt`, `protocol.violation`, plus the session and connection events |

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `banner` | string | `Dovecot ready.` | Text after the capabilities in the `* OK` greeting. |
| `credentials` | list of rules | none | Which logins succeed. See [credential rules](ssh.md#credential-rules). With no allow rule, every login fails and credentials are only recorded. |
| `max_auth_attempts` | integer | `3` | Failed logins before the connection is closed (1 to 20). |
| `failure_delay_seconds` | number | `2.0` | Pause after a failed login (0 to 10). |
| `hostname` | string | `mail.example.com` | Name of the generated TLS certificate and in message identifiers. |
| `domain` | string | `example.com` | Domain of the address a message is addressed to. |
| `messages` | list | three short office messages | The messages in the `INBOX`. Each has `sender`, `subject`, `body` and `age_days`; see [POP3 decoy messages](pop3.md#decoy-messages). |
| `max_errors` | integer | `10` | Refused commands before the connection is closed (1 to 100). |
| `tls` | boolean | `true` | Offer `STARTTLS` with a generated certificate. |
| `key_directory` | path | none | Where the certificate is kept. Without it a new one is made at every start. |

TLS from the first byte (port 993) is configured on the listen entry with
`tls.certificate` and `tls.private_key`. See [configuration](../configuration.md#listen).

## Behaviour

- **Greeting and capabilities.** `* OK [CAPABILITY IMAP4rev1 LITERAL+ SASL-IR
  STARTTLS AUTH=PLAIN AUTH=LOGIN] <banner>`. `STARTTLS` is left out once TLS is
  active, and the `AUTH` mechanisms after login.
- **Logins.** `LOGIN` is recorded with method `password`, and `AUTHENTICATE PLAIN`
  and `AUTHENTICATE LOGIN` with method `plain` and `login`. A failed login is
  answered `NO [AUTHENTICATIONFAILED]`. The failure that reaches `max_auth_attempts`
  is answered `* BYE Too many failed logins.` and closes the connection.
- **Commands.** Before login: `CAPABILITY`, `NOOP`, `LOGOUT`, `STARTTLS`,
  `AUTHENTICATE`, `LOGIN`. After login: `LIST`, `LSUB`, `NAMESPACE`, `SELECT`,
  `EXAMINE`, `STATUS`, `SUBSCRIBE`, `UNSUBSCRIBE`. With a mailbox selected: `CHECK`,
  `CLOSE`, `UNSELECT`, `EXPUNGE`, `SEARCH`, `FETCH`, `STORE` and `UID` with `FETCH`,
  `SEARCH`, `STORE`. `CREATE`, `DELETE`, `RENAME`, `APPEND` and `COPY` are refused
  with `NO [NOPERM]`. Every command is recorded as a `command.executed` event, without
  its tag. `LOGIN` is recorded as `LOGIN <username>` and `AUTHENTICATE` as
  `AUTHENTICATE <mechanism>`, because the password is recorded as a login. Literals in
  a recorded command appear as quoted strings.
- **Mailboxes.** `INBOX`, `Drafts`, `Sent`, `Trash` and `Junk`. Only the `INBOX` holds
  messages. Each connection works on its own copy: `\Deleted` messages are removed
  by `EXPUNGE` or `CLOSE`, flags can be changed, and nothing is kept after the
  connection ends. `EXAMINE` opens a mailbox read-only.
- **Fetch.** `FLAGS`, `UID`, `RFC822.SIZE`, `INTERNALDATE`, `ENVELOPE`, `BODY` and
  `BODYSTRUCTURE` (always one `text/plain` part), `RFC822`, `RFC822.HEADER`,
  `RFC822.TEXT`, and `BODY[]` and `BODY.PEEK[]` with the sections empty, `HEADER`,
  `TEXT`, `1`, `HEADER.FIELDS` and `HEADER.FIELDS.NOT`, with an optional partial
  range. `ALL`, `FAST` and `FULL` are accepted. Reading a message without `PEEK` sets
  `\Seen`, unless the mailbox is read-only.
- **Reading is recorded.** The first time a connection reads a message's content with
  `RFC822`, `RFC822.TEXT`, `RFC822.HEADER` or a `BODY` section, a `file.downloaded`
  event is emitted with the filename `message-<n>.eml`, the size and `sha256` of the
  whole message, and the content type `message/rfc822`.
- **Search.** `ALL`, `SEEN`, `UNSEEN`, `DELETED`, `UNDELETED`, `FLAGGED`, `UNFLAGGED`,
  `ANSWERED`, `UNANSWERED`, `DRAFT`, `UNDRAFT`, `NEW`, `OLD`, `RECENT`, `FROM`, `TO`,
  `CC`, `SUBJECT`, `BODY`, `TEXT`, `NOT`, sequence sets and parenthesised groups,
  optionally after `CHARSET`.
- **Store.** `FLAGS`, `+FLAGS` and `-FLAGS`, with or without `.SILENT`, with at most
  16 flags of letters, digits, `$`, `_` and `-`, optionally starting with a backslash.
- **STARTTLS.** After `OK Begin TLS negotiation now.` the connection switches to TLS
  and the client logs in over it. A failed handshake is recorded as a
  `protocol.violation` with reason `tls_handshake_failed`.
- **Errors.** Malformed commands, unknown commands, commands in the wrong state and
  invalid arguments are answered `BAD` and counted; after `max_errors` of them the
  connection is closed with `* BYE`. An unknown command is also recorded as a
  `protocol.violation` with reason `unknown_command`.
- **Limits.** A line longer than 2048 bytes closes the connection (reason
  `line_too_long`). A literal larger than 65536 bytes, or a command larger than 131072
  bytes with its literals, closes the connection with a `protocol.violation` of reason
  `literal_too_large`. A command has at most 1000 tokens, lists nest at most 8
  deep, and sequence sets name at most 1000 items.

## Events

| Rule id | Event | Meaning |
|---|---|---|
| `imap-starttls-injection` | `exploit.attempt`, category `protocol_abuse`, confidence high | Bytes arrived in the same packet as `STARTTLS` (CVE-2011-0411). They are dropped, never executed. |

## Safety

- Nothing is sent, forwarded or written outside the connection's memory. Messages
  are built from the configuration, never from client input, and `APPEND` is refused.
- Every limit above bounds what one command can make the server read, parse or send.
