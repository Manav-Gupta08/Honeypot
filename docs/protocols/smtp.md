# SMTP honeypot

The `smtp` plugin is a mail server that looks like Postfix on Ubuntu. It records every
login, command and message it is sent, tests that senders make for open relays and
mailbox lists, and recognises a few attacks on mail servers. It never delivers,
forwards or bounces a message, and it opens no outbound connection of any kind.

| Property | Value |
|---|---|
| Plugin id | `smtp` |
| Protocol | `smtp` over TCP, default port 2525 |
| Interaction levels | 2 |
| Outbound network | none |
| Events | `authentication.attempt`, `authentication.success`, `command.executed`, `email.received`, `exploit.attempt`, `service.enumerated`, `protocol.violation`, plus the session and connection events |

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `hostname` | string | `mail.example.com` | Name in the greeting and in the reply to `EHLO`. |
| `banner` | string | `ESMTP Postfix (Ubuntu)` | Text after the hostname in the `220` greeting. |
| `local_domains` | list of domains | `[example.com]` | Domains the server accepts mail for. The part of `hostname` after its first dot is always local too. |
| `mailboxes` | list of names | `admin`, `administrator`, `info`, `root`, `support`, `webmaster` | Local parts that exist, besides `postmaster`. Other local recipients are refused as unknown users. |
| `credentials` | list of rules | none | Which `AUTH` logins succeed. See [credential rules](ssh.md#credential-rules). With no allow rule, every login fails and credentials are only recorded. |
| `max_auth_attempts` | integer | `3` | Failed logins before the connection is closed (1 to 20). |
| `failure_delay_seconds` | number | `2.0` | Pause after a failed login (0 to 10). |
| `open_relay` | boolean | `false` | Accept recipients in other domains from clients that did not log in. The messages are still never sent anywhere. |
| `max_message_bytes` | integer | `1048576` | Largest message kept, 1024 to 64 MiB. It is also the `SIZE` the server announces. |
| `max_recipients` | integer | `100` | Recipients accepted for one message (1 to 1000). |
| `max_messages_per_connection` | integer | `20` | Messages accepted on one connection (1 to 1000). |
| `max_errors` | integer | `10` | Refused commands before the connection is closed (1 to 100). |
| `tls` | boolean | `true` | Offer `STARTTLS` with a generated certificate. |
| `key_directory` | path | none | Where the certificate is kept. Without it a new one is made at every start. |

TLS from the first byte (port 465) is configured on the listen entry with
`tls.certificate` and `tls.private_key`, like any other TCP service. See
[configuration](../configuration.md#listen).

## Behaviour

- **Greeting and extensions.** The greeting is `220 <hostname> <banner>`. `EHLO`
  announces `PIPELINING`, `SIZE`, `VRFY`, `STARTTLS` (while TLS is offered and not yet
  active), `AUTH PLAIN LOGIN`, `ENHANCEDSTATUSCODES`, `8BITMIME` and `SMTPUTF8`.
- **Commands.** `HELO`, `EHLO`, `MAIL`, `RCPT`, `DATA`, `RSET`, `NOOP`, `QUIT`,
  `VRFY`, `EXPN`, `HELP`, `STARTTLS` and `AUTH`. Each is recorded as a
  `command.executed` event with the line as sent. For `AUTH` only the mechanism is
  recorded, because the credentials follow it and are recorded as a login.
  Commands out of order are refused with `503`, as Postfix does.
- **Logins.** `AUTH PLAIN` and `AUTH LOGIN` are recorded with method `plain` or
  `login`, including the continuation lines of `AUTH LOGIN`. A login that matches a
  credential rule lets the client relay: it may name recipients in any domain.
- **Recipients.** A recipient in a local domain is accepted when its local part is in
  `mailboxes` (or is `postmaster`) and refused with `550 5.1.1` otherwise. A recipient
  in another domain is refused with `554 5.7.1 Relay access denied` unless the client
  logged in or `open_relay` is set.
- **Messages.** After `DATA` the message is read up to the line holding a single dot,
  with dot-stuffing removed. It is recorded as one `email.received` event and then
  discarded: only a bounded summary is kept (see below). The reply is
  `250 2.0.0 Ok: queued as <id>`, but nothing is queued.
  - A message larger than `max_message_bytes` is refused with `552`. Its size is
    counted in full, the part within the limit is hashed, and the event has
    `truncated: true`. A `MAIL FROM` that declares a larger `SIZE` is refused at once.
  - Like Postfix, a line ending in a bare line feed is accepted as a line, but the
    end of the data needs a carriage return and line feed, and so does the line before
    it.
- **STARTTLS.** After `220 2.0.0 Ready to start TLS` the connection switches to TLS and
  the client must start again with `EHLO`. A failed handshake is recorded as a
  `protocol.violation` with reason `tls_handshake_failed`.
- **Errors.** Unknown commands get `502 5.5.2`. A command line longer than 4096 bytes,
  or a message line longer than 65536 bytes, closes the connection with a
  `protocol.violation` of reason `line_too_long`. After `max_errors` refused commands
  the server answers `421 4.7.0` and closes the connection.

## Events

`email.received` is emitted once for each message, with the envelope and a summary of
what the message contains. See [the event schema](../events.md#email-messages).

| Rule id | Event | Meaning |
|---|---|---|
| `smtp-relay-test` | `service.enumerated`, category `relay_probe` | A recipient in another domain was named. The resource is the address. Emitted for every such recipient, whether or not it was accepted. |
| `smtp-vrfy` | `service.enumerated`, category `user_enumeration` | `VRFY` was used. The resource is the address. |
| `smtp-expn` | `service.enumerated`, category `user_enumeration` | `EXPN` was used. It is always refused. |
| `smtp-recipient-harvest` | `service.enumerated`, category `user_enumeration` | The fifth local recipient that does not exist was refused on one connection. Emitted once per connection. |
| `smtp-exim-expansion` | `exploit.attempt`, category `command_injection`, confidence high | `${run`, `${sg`, `${readfile`, `${readsocket` or `${perl` in an address, as used against Exim (CVE-2019-10149). |
| `smtp-address-injection` | `exploit.attempt`, category `command_injection`, confidence high | `${`, `$(`, a backtick, or `|` or `;` followed by a command in an address, in `MAIL FROM`, `RCPT TO` or `VRFY`. |
| `smtp-starttls-injection` | `exploit.attempt`, category `protocol_abuse`, confidence high | Bytes arrived in the same packet as `STARTTLS` (CVE-2011-0411). They are dropped, never executed. |
| `smtp-smuggling` | `exploit.attempt`, category `protocol_abuse`, confidence medium | The line before an end-of-data line ended in a bare line feed, or a line was a single dot without a carriage return (CVE-2023-51764). The sequence does not end the message, so what follows it stays part of the message. It is linked to the `email.received` event. |

The address rules are checked in the address of `MAIL FROM` and `RCPT TO`, and in the
argument of `VRFY`. The `location` of their findings is `sender`, `recipient` or
`command`.

## Safety

- Nothing is delivered, relayed, bounced or forwarded, with or without `open_relay`,
  and a message that names a URL or host never causes a connection to it.
- A message is parsed with the Python standard library, within `max_message_bytes`, on a
  worker thread. Its attachments are hashed and not opened or decoded beyond their transfer
  encoding, unless the [malware collection](../malware-collection.md) is enabled: it stores
  and examines them. Parsing a malformed message cannot fail the connection: the event is
  still recorded, with less detail.
- The body preview, headers, links and attachment list in an event are bounded, so
  a message cannot make an event grow without limit.
- `open_relay: true` makes the server look like a real open relay, which attracts
  spam in volume. Each connection is still limited by the listener's byte, time and
  rate limits.
