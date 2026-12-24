# Event schema

Every observation is recorded as an event. All events share one envelope. The `data`
payload depends on the event type and is validated against a fixed model for that
type. The schema is versioned: this document describes version `1.5`.

## Envelope

| Field | Type | Description |
|---|---|---|
| `schema_version` | string | `"1.5"` for events written by this version. Events of versions `1.0` to `1.4` are still read. |
| `event_id` | UUID | Unique id of the event. Used to de-duplicate retried deliveries. |
| `type` | string | One of the [event types](#event-types). |
| `timestamp` | string | UTC time with microseconds, in ISO 8601 format. |
| `sensor_id` | string | `sensor.id` from the configuration. |
| `honeypot` | string | Plugin id, for example `http`. |
| `instance` | string | Instance name from the configuration. |
| `session_id` | UUID or null | The session the event belongs to. |
| `transport` | string or null | `tcp` or `udp`. |
| `protocol` | string or null | Protocol name declared by the plugin, for example `http`. |
| `source` | object or null | `{"ip": ..., "port": ...}` of the remote peer. IPv4-mapped IPv6 addresses are stored as IPv4. |
| `destination` | object or null | `{"ip": ..., "port": ...}` of the local listener. |
| `data` | object | Type-specific payload (see below). |
| `tags` | list of strings | Labels added by plugins and enrichers. |

Strings that an attacker controls are truncated rather than rejected. Their limits
are:

| Kind | Limit (characters) | Examples |
|---|---|---|
| Short | 256 | methods, reasons |
| Normal | 4096 | targets, usernames |
| Long | 16384 | commands, body previews |

A truncated value ends with `...[truncated]`. Request headers are limited to the
first 100.

## Event types

| Type | Emitted when | Payload fields |
|---|---|---|
| `session.started` | A session opens | `interaction_level` (1 to 4) |
| `session.ended` | A session closes | `reason`, `duration_seconds`, `event_count` |
| `connection.opened` | A TCP connection is accepted | `tls` (boolean) |
| `connection.closed` | A TCP connection ends | `reason`, `duration_seconds`, `bytes_received`, `bytes_sent` |
| `authentication.attempt` | Credentials are submitted | `method`, `username`, `password` (nullable), `target` (nullable), `key_fingerprint` (nullable), `domain` (nullable), `workstation` (nullable), `credential_hash` (nullable) |
| `authentication.success` | A simulated login is accepted | `method`, `username` |
| `command.executed` | A command is submitted to a simulated system, or a request to an industrial device | `command`, `working_directory` (nullable), `prompt` (nullable) |
| `request.received` | An HTTP, CoAP or SSDP request is parsed | `method`, `target`, `path`, `query`, `http_version`, `host`, `user_agent`, `headers` (list of `[name, value]`), `body_size`, `body_sha256`, `body_preview`, `body_truncated` |
| `file.uploaded` | A client sends a file, or a command or statement of the client writes one | `filename`, `size`, `sha256`, `content_type`, `truncated` |
| `file.downloaded` | A client retrieves a file or reads a decoy mail message | same as `file.uploaded` |
| `protocol.violation` | Input violates the protocol | `reason`, `detail`, `raw_preview` |
| `exploit.attempt` | A detection rule matches | `category`, `rule_id`, `description`, `confidence` (`low`, `medium`, `high`), `location`, `evidence`, `related_event_id` |
| `service.enumerated` | Reconnaissance is recognised | `category`, `rule_id`, `description`, `resource`, `related_event_id` |
| `client.identified` | A client announces its software | `software`, `detail` (nullable) |
| `query.received` | A DNS query is answered | `name`, `query_type`, `query_class`, `opcode`, `recursion_desired`, `response_code`, `transaction_id` |
| `database.query` | A database decoy receives a statement or command | `statement`, `operation`, `database` (nullable), `error` (nullable) |
| `canary.triggered` | An event contains a [canary token](canary-tokens.md) | `canary`, `kind`, `field`, `issued_by` (nullable), `issued_to` (nullable), `related_event_id` |
| `sample.collected` | A file went through the [malware collection](malware-collection.md) | `sha256`, `size`, `filename`, `truncated`, `first_seen`, `stored`, `analysis`, `file_type`, `description`, `verdict`, `score`, `families`, `rules`, `indicators`, `related_event_id` |
| `email.received` | A mail honeypot receives a message | `helo`, `mail_from`, `recipients`, `authenticated_as`, `subject`, `message_id`, `size`, `sha256`, `headers`, `body_preview`, `truncated`, `attachments`, `urls` |

`related_event_id` links a finding to the event that caused it, such as a
`request.received` or `database.query` event.

Field notes:
- `method` of `authentication.attempt` names how the credentials arrived:
  `password` (SSH, Telnet, FTP, POP3, IMAP, Redis, PostgreSQL), `publickey` (SSH), `form`,
  `json`, `xmlrpc` or `http-basic` (HTTP, Elasticsearch, device web interface), `md5` or `scram-sha-256`
  (PostgreSQL), `scram-sha-1` or `scram-sha-256` (MongoDB), and
  `mysql_native_password` or `mysql_clear_password` (MySQL), `plain` or `login`
  (SMTP, POP3, IMAP), `ntlmv2`, `ntlmv1` or `anonymous` (SMB, RDP), `vnc` or
  `none` (VNC), `password` or `anonymous` (MQTT), `s7-session-password` (S7comm) and
  `bacnet-password` (BACnet). The last two have no username. The cloud honeypots use
  `aws-sigv4` and `aws-sigv2` (S3), `docker-registry` (Docker), and `kubernetes-token` and
  `http-basic` (Kubernetes).
- `password` is null when the client proved knowledge of a password without
  sending it, as hashed database logins, NTLM and VNC authentication do, and the
  password was not among the ones the decoy checked. See [database
  logins](#database-logins).
- `target` is the database a database client logs in to, when it names one, the bucket and
  key of a signed S3 request, or the registry whose credentials a Docker client sends.
- `key_fingerprint` is the SHA256 fingerprint of an offered SSH public key, in the
  format `ssh-keygen -l` prints.
- `domain` and `workstation` are the Windows domain and computer name an SMB or RDP
  client logs in with.
- `credential_hash` is what a client sent instead of a password, in a format password
  crackers read. SMB and RDP record NTLM answers in the formats of hashcat modes 5600
  and 5500, and VNC records the challenge and answer in the format of John the
  Ripper's `vnc` mode. See [SMB logins](protocols/smb.md#logins), [RDP
  logins](protocols/rdp.md#logins) and [VNC logins](protocols/vnc.md#logins).
- `prompt` is set when a command line was typed in answer to a prompt, such as
  `New password:`, rather than at the shell prompt. Such lines may hold passwords.
- `client.identified` records what a client says about itself: once per SSH
  connection with the client's version line as `detail`, the client metadata that
  MySQL, PostgreSQL and MongoDB clients send, once per SMB or RDP connection the
  Windows version in the client's NTLM messages, the build and settings an RDP client
  sends without NLA, the version line of a VNC client, and the protocol version and
  client identifier of an MQTT client.
- `request.received` describes a CoAP request with the fields of an HTTP one; see [the
  CoAP honeypot](protocols/coap.md#events). SSDP searches are recorded the same way; see
  [the UPnP honeypot](protocols/upnp.md#events).
- `query.received` is described in [the DNS honeypot](protocols/dns.md#events).
- `canary.triggered` is described in [canary tokens](canary-tokens.md#the-event).
- `database.query` is described [below](#database-queries).
- `email.received` is described [below](#email-messages).
- `file.uploaded` has no `filename` when the content was sent to a command, not to a file.
  Its `size` and `sha256` describe the content that the honeypot received; with `truncated`,
  only the part it kept may be hashed.
- `sample.collected` is described [below](#collected-samples).

### Database queries

The database decoys record every statement or command as a `database.query` event:

- `statement` is the text as the client sent it: an SQL statement, a Redis command
  line, the JSON of a MongoDB command, or the method, path and body of an
  Elasticsearch request. Values bound to a prepared statement follow it on a line
  of its own, as `-- parameters: [...]`.
- `operation` is the kind of statement, such as `SELECT`, `CONFIG SET`, `find` or
  `search`.
- `database` is the database the statement ran in, if any.
- `error` is the error returned to the client, if any.

The event carries `database:<kind>` tags for what the statement did. Attacks and
reconnaissance found in it are reported as separate `exploit.attempt` and
`service.enumerated` events whose `related_event_id` is the query's `event_id`.

### Email messages

A mail honeypot records each message it accepts as one `email.received` event:

- `helo` is the name the client gave in `HELO` or `EHLO`, `mail_from` the envelope
  sender (empty for a bounce) and `recipients` the envelope recipients, at most 100.
- `authenticated_as` is the username of a login that succeeded on the connection,
  or null.
- `subject` and `message_id` are the values of those headers, with encoded words
  decoded. `headers` lists the first 100 header fields as `[name, value]` pairs.
- `size` is the number of bytes received, `sha256` the hash of the bytes kept, and
  `truncated` is true when the message was larger than the honeypot keeps.
- `body_preview` is the start of the first plain-text part, or of the first HTML part
  if there is none, up to 4096 characters.
- `attachments` lists up to 50 parts that are not text or that have a file name, with
  their `filename`, `content_type`, `size` and `sha256` after transfer decoding.
  Their content is kept only by the [malware collection](malware-collection.md).
- `urls` lists up to 50 `http` and `https` links found in the text parts.

### Collected samples

With the [malware collection](malware-collection.md) enabled, each file it takes ends in one
`sample.collected` event, whether it is new or known:

- The envelope is that of the event that brought the file, so the session and source are the
  same. `related_event_id` is the id of that event, a `file.uploaded` or `email.received`
  one.
- `sha256` and `size` describe the collected content. `truncated` is true if the client sent
  more than that.
- `first_seen` is true the first time this content is collected, and `stored` tells whether
  it is in the quarantine.
- `analysis` is `completed`, `failed` or `skipped`. It is skipped when the analysis is
  turned off or the sensor is stopping. The other fields are only set after a completed
  analysis.
- `file_type` is a short name such as `elf`, `shell` or `zip`, and `description` a line
  about the file.
- `verdict` is `malicious`, `suspicious` or `unknown`, and `score` is from 0 to 100. See
  [verdicts](malware-collection.md#verdicts).
- `rules` lists the names of the YARA rules and findings behind the verdict, and `families`
  the families they name.
- `indicators` lists addresses, hosts, wallets and keys in the file as `{"type": ...,
  "value": ...}`. The types are `url`, `domain`, `ip`, `email`, `ssh-key`,
  `bitcoin-address`, `monero-address` and `ethereum-address`.

The three lists hold at most 50 entries each. The full report is shown by `honeypot samples
show`.

### Database logins

Database protocols that hash the password on the client (MySQL's native
authentication, PostgreSQL's `md5` and `scram-sha-256`, MongoDB's SCRAM) never send
it. The decoy checks the client's proof against a list of candidates: the
passwords of the credential rules for that username, common passwords and the
username itself. When one matches, it is recorded as `password`; otherwise
`password` is null and only a rule accepting any password can let the login in.

### Session and connection end reasons

| Reason | Meaning |
|---|---|
| `completed` | The handler finished or the client closed the connection |
| `idle_timeout` | No activity for `idle_timeout_seconds` |
| `session_timeout` | The session reached `session_timeout_seconds` |
| `byte_limit` | The client sent more than `max_bytes_per_session` |
| `connection_error` | The connection failed (reset, broken pipe, TLS error) |
| `handler_error` | The plugin raised an unexpected exception (logged) |
| `shutdown` | The sensor is stopping |

### Ordering

A TCP session always starts with `session.started` and `connection.opened`. It always ends
with `connection.closed` and `session.ended`. Events of one session are delivered in the
order they were emitted. Only `sample.collected` may follow later, because the analysis of a
file does not hold up the session.

## Tags

| Tag | Added by | Meaning |
|---|---|---|
| `source:loopback` | Pipeline enricher | The source is a loopback address. |
| `source:non-global` | Pipeline enricher | The source is a private, link-local or otherwise non-routable address. |
| `user-agent:missing` | HTTP | The request had no `User-Agent` header. |
| `tool:<name>` | HTTP | The `User-Agent` matches a known tool, for example `tool:sqlmap` or `tool:nikto`. |
| `proxy-request` | HTTP | The request target was an absolute URL (a proxy request). |
| `command:<kind>` | Honeypots with a [simulated system](simulated-system.md) | What a command line tried to do, for example `command:download` or `command:persistence`. See [command tags](simulated-system.md#command-tags). |
| `client:<name>` | SSH | The client software, for example `client:openssh` or `client:libssh`. |
| `ssh:scp` | SSH | A file received through the older protocol of `scp`. |
| `ssh:sftp` | SSH | A file sent or read, or a directory changed, through SFTP, which current versions of `scp` use too. |
| `ssh:input` | SSH | Content a client sent to a command. |
| `shell:written` | Honeypots with a [simulated system](simulated-system.md) | A file that commands wrote. |
| `verdict:<verdict>` | Malware collection | The verdict on a sample: `malicious`, `suspicious` or `unknown`. |
| `ssh:forwarding` | SSH | A refused port forwarding request. |
| `dns:<kind>` | DNS | Notable queries and replies, for example `dns:zone-transfer` or `dns:truncated`. See [DNS tags](protocols/dns.md#events). |
| `vnc:keyboard` | VNC | A line typed on the desktop. See [what is recorded](protocols/vnc.md#what-is-recorded). |
| `vnc:clipboard` | VNC | Text put on the clipboard. |
| `database:<kind>` | Database decoys | What a `database.query` did: `read`, `write`, `destruction`, `administration`, `configuration`, `execution`, `file-access`, `recon` or `replication`. A `file.uploaded` with `database:file-access` is a file that a statement wrote or was refused to write. |

## Example

```json
{
  "schema_version": "1.5",
  "event_id": "9c6c1f5e-2d0b-4a55-9b1e-3f0f6f0ad3c2",
  "type": "exploit.attempt",
  "timestamp": "YYYY-MM-DDTHH:MM:SS.ffffffZ",
  "sensor_id": "sensor-01",
  "honeypot": "http",
  "instance": "blog",
  "session_id": "4e7d2a9b-81c3-4f6e-9a2d-5b8c0e1f3a47",
  "transport": "tcp",
  "protocol": "http",
  "source": {"ip": "203.0.113.45", "port": 51234},
  "destination": {"ip": "192.0.2.10", "port": 8080},
  "data": {
    "category": "sql_injection",
    "rule_id": "sqli-quoted-tautology",
    "description": "Quote-terminated boolean tautology such as ' OR '1'='1",
    "confidence": "high",
    "location": "query:id",
    "evidence": "1' OR '1'='1",
    "related_event_id": "1b9f0c4e-6a2d-4c3b-8e7f-0d5a9c2b4e61"
  },
  "tags": []
}
```

## JSON Lines output

The `jsonl` sink writes one event per line in exactly this format, encoded as ASCII:
non-ASCII characters are escaped as `\uXXXX`. Each line is a complete JSON document,
so the file can be read with `jq`, shipped by a log forwarder, or loaded into any
analytics platform. `honeypot investigations` reads the SQLite storage, not this file.

## SQLite storage

The `sqlite` sink keeps two tables.

**`events`** holds one row per event:

- every envelope field has its own column; `source` and `destination` are split into
  `source_ip`, `source_port`, `destination_ip` and `destination_port`,
- `data` and `tags` are stored as JSON text.

Indexes cover session, type, source address and time. The
[investigations](investigations.md) commands work on these events, and store nothing in the
database.

**`sessions`** holds one row per session, maintained from `session.started` and
`session.ended` events:

- identity and network context,
- `interaction_level`,
- `started_at`, `ended_at`,
- `end_reason`, `duration_seconds`.

The schema version is kept in `PRAGMA user_version`. Migrations are applied in order
when the database is opened for writing. A database from a newer version is refused
instead of being modified.

## Compatibility

Within a major schema version, new optional payload fields and new event types may be
added. Consumers should ignore fields they do not know. Removing or renaming a field,
or changing its meaning, requires a new major version.
