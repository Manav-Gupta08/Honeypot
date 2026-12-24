# Configuration reference

Honeypot is configured with a YAML file passed to `honeypot run --config FILE`. An
annotated example is in
[`configs/honeypot.example.yaml`](../configs/honeypot.example.yaml).

Always check a configuration before using it:

```console
$ honeypot config validate configs/honeypot.yaml
```

Validation checks the whole file:

- every key and value,
- that each plugin exists,
- each instance's `settings`, including that the HTTP profile loads,
- the YARA rules, if malware collection is enabled.

## General rules

- **Unknown keys are errors.** A misspelled key is reported instead of being ignored.
- **Duplicate keys are errors**, at any level of nesting.
- **Relative paths** are resolved against the directory that contains the
  configuration file, and `~` is expanded.
- **Limits:** the file must be a YAML mapping and at most 1 MiB.
- **Immutability:** the configuration is read once at startup. Changes take effect
  after a restart.

Without `--config`, `honeypot run PLUGIN...` uses the defaults below, with three
sinks:

- `console`,
- `jsonl` at `var/events.jsonl`,
- `sqlite` at `var/honeypot.db`.

These paths are relative to the current directory. `--listen HOST:PORT` sets the
address when a single plugin is named. For a plugin with two protocols on the same
transport, such as SMB or Kubernetes, it sets the address of the first protocol only.
`--collect` turns on the [malware collection](#collection) with its quarantine in
`var/quarantine`.

## Top level

| Key | Type | Default | Description |
|---|---|---|---|
| `version` | integer | `1` | Configuration format version. Only `1` is accepted. |
| `sensor` | mapping | | See [sensor](#sensor). |
| `logging` | mapping | | See [logging](#logging). |
| `health` | mapping | | See [health](#health). |
| `telemetry` | mapping | | See [telemetry](#telemetry). |
| `collection` | mapping | | Malware collection, off by default. See [collection](#collection). |
| `canary_tokens` | list | `[]` | Made-up values to recognise in what clients send. See [canary_tokens](#canary_tokens). |
| `honeypots` | list | `[]` | Honeypot instances. See [honeypots](#honeypots). |

## sensor

| Key | Type | Default | Description |
|---|---|---|---|
| `id` | string | `sensor-01` | Identifies this sensor in every event. 1 to 64 characters: lowercase letters, digits, `.`, `_`, `-`; it must start with a letter or digit. |

## logging

These settings control the platform's own diagnostic messages, written to standard
error. Attacker activity is recorded as events (see [telemetry](#telemetry)).

| Key | Type | Default | Description |
|---|---|---|---|
| `level` | string | `INFO` | `DEBUG`, `INFO`, `WARNING` or `ERROR`. `honeypot run --log-level` overrides it. |
| `format` | string | `text` | `text` for people, `json` for log collectors. Control characters are escaped in both. |

## health

| Key | Type | Default | Description |
|---|---|---|---|
| `interval_seconds` | number | `30` | How often plugins are checked (1 to 3600). |
| `status_file` | path | none | If set, the engine status is written here atomically at startup, after every check and at shutdown. `honeypot health` reads it. |

## telemetry

| Key | Type | Default | Description |
|---|---|---|---|
| `queue_size` | integer | `10000` | Maximum number of events waiting for delivery. When the queue is full, new events are dropped and counted. |
| `batch_size` | integer | `200` | Maximum number of events delivered to a sink at once. |
| `dedup_cache_size` | integer | `10000` | Number of recent event ids remembered to suppress duplicates. `0` disables this. |
| `shutdown_timeout_seconds` | number | `10` | Maximum time to deliver queued events at shutdown. |
| `retry.attempts` | integer | `3` | Delivery attempts per batch and sink (1 to 10). |
| `retry.backoff_seconds` | number | `0.5` | Delay before the first retry. It doubles with each attempt. |
| `sinks` | list | one `console` sink | Where events go. Every event goes to every sink. At least one sink is required. |

### Sinks

| Type | Keys | Description |
|---|---|---|
| `console` | none | One summary line per event on the `honeypot.events` logger. At most one console sink is allowed. |
| `jsonl` | `path` (required) | One JSON object per line, ASCII only. The file is created with mode `0640`. |
| `sqlite` | `path` (required) | SQLite database queried by `honeypot sessions` and `honeypot events`. The file is created with mode `0640`. |

Two file sinks may not share a path.

## collection

Keeps the files attackers send and analyses them without running them. Read [malware
collection](malware-collection.md) before enabling it.

| Key | Type | Default | Description |
|---|---|---|---|
| `enabled` | boolean | `false` | Whether files are collected. |
| `directory` | path | `quarantine` | Where samples and their index are stored. Created with mode `0700`. |
| `max_sample_bytes` | integer | `33554432` | Largest file collected, 1 KiB to 1 GiB. Files wait in memory for their analysis, so large values need memory. |
| `max_samples` | integer | `10000` | Most files stored. |
| `max_total_bytes` | integer | `1073741824` | Most bytes stored in total. |
| `max_bytes_per_source` | integer | `67108864` | Most bytes stored of files that one source address was the first to send. |
| `min_free_bytes` | integer | `536870912` | Nothing is stored if the disk would have less room than this afterwards. |
| `retention_days` | integer | none | Content that nobody has sent for this many days is deleted. Its hash and report are kept. |
| `analysis.enabled` | boolean | `true` | Whether collected files are analysed. |
| `analysis.timeout_seconds` | number | `30` | Longest analysis of one file (1 to 600). |
| `analysis.memory_mb` | integer | `512` | Most memory the analysis of one file may use, in MiB (128 to 16384). |
| `analysis.rules` | list of paths | `[]` | YARA rule files, or directories searched for `.yar` and `.yara` files, used besides the built-in rules. At most 256 entries. |

The size of what a honeypot receives is limited by its own settings and by
`limits.max_bytes_per_session` first.

## canary_tokens

Each entry is a made-up value that you planted where an attacker may find it. When it
appears in what a client sends to any honeypot, a `canary.triggered` event is recorded. See
[canary tokens](canary-tokens.md). At most 256 entries are allowed.

| Key | Type | Default | Description |
|---|---|---|---|
| `name` | string | required | Names the token in events. Unique, with the same character rules as `sensor.id`. |
| `value` | string | required | The text to recognise, 8 to 1024 characters, in upper or lower case. Unique. |
| `kind` | string | `credential` | `credential`, `url`, `hostname`, `document` or `other`. |

## honeypots

Each entry is one honeypot instance. The same plugin can run several times with
different names, addresses and settings.

| Key | Type | Default | Description |
|---|---|---|---|
| `plugin` | string | required | Plugin id. `honeypot plugins list` shows the installed ones. |
| `name` | string | the plugin id | Instance name, unique across the file. Same character rules as `sensor.id`. |
| `enabled` | boolean | `true` | Disabled instances are validated but not started. |
| `listen` | list | see below | Addresses to listen on. |
| `limits` | mapping | see below | Resource limits for this instance. |
| `settings` | mapping | `{}` | Plugin-specific settings, validated by the plugin. See the settings of [HTTP](protocols/http.md#settings), [SSH](protocols/ssh.md#settings), [Telnet](protocols/telnet.md#settings), [FTP](protocols/ftp.md#settings), [SMTP](protocols/smtp.md#settings), [POP3](protocols/pop3.md#settings), [IMAP](protocols/imap.md#settings), [SMB](protocols/smb.md#settings), [RDP](protocols/rdp.md#settings), [VNC](protocols/vnc.md#settings), [MQTT](protocols/mqtt.md#settings), [CoAP](protocols/coap.md#settings), [UPnP](protocols/upnp.md#settings), [device web interfaces](protocols/device-web.md#settings), [Modbus](protocols/modbus.md#settings), [S7comm](protocols/s7comm.md#settings), [BACnet](protocols/bacnet.md#settings), [cloud metadata](protocols/cloud-metadata.md#settings), [S3](protocols/s3.md#settings), [Docker](protocols/docker.md#settings), [Kubernetes](protocols/kubernetes.md#settings), [DNS](protocols/dns.md#settings), [MySQL](protocols/mysql.md#settings), [PostgreSQL](protocols/postgresql.md#settings), [Redis](protocols/redis.md#settings), [MongoDB](protocols/mongodb.md#settings) and [Elasticsearch](protocols/elasticsearch.md#settings). |

### listen

If `listen` is empty or missing, the instance listens on `127.0.0.1` on the plugin's
default port for each protocol.

| Key | Type | Default | Description |
|---|---|---|---|
| `host` | string | `127.0.0.1` | An IPv4 or IPv6 address, or `localhost`. Host names are not accepted. Use `0.0.0.0` or `::` for all interfaces. |
| `port` | integer | required | 0 to 65535. `0` picks a free port, which is useful for tests. |
| `protocol` | string | none | For plugins that serve several protocols: which protocol this entry is for. Without it, the entry applies to every protocol of the plugin. |
| `tls.certificate` | path | | PEM certificate chain. Enables TLS on this TCP listener. |
| `tls.private_key` | path | | PEM private key for the certificate. |

Two entries of one instance must not have the same host, port and protocol. TLS is
refused on UDP protocols. No two listeners, in one instance or in different ones, may
use the same host, port and transport: an entry without `protocol` for a plugin with
two TCP protocols, such as SMB or Kubernetes, would open both on one port and is refused. Port `0`
is exempt, and addresses are compared as written, so `0.0.0.0` and `127.0.0.1` do
not clash here but may when the operating system binds them.

### limits

| Key | Type | Default | Description |
|---|---|---|---|
| `max_connections` | integer | `512` | Concurrent connections (TCP) or sessions (UDP) per listener. |
| `max_connections_per_source` | integer | `32` | Concurrent connections from one source address. Must not exceed `max_connections`. |
| `connection_rate_per_source` | number | `10` | Sustained new connections (TCP) or datagrams (UDP) per second from one address. |
| `connection_burst_per_source` | integer | `20` | Short bursts allowed above the sustained rate. |
| `idle_timeout_seconds` | number | `60` | A session with no activity for this long is closed. Must not exceed `session_timeout_seconds`. |
| `session_timeout_seconds` | number | `600` | Maximum session length. |
| `max_bytes_per_session` | integer | `4194304` | Maximum bytes received in one session (at least 1024). |
| `max_response_ratio` | number | `3.0` | UDP only: a reply may be at most this many times the size of the request, so the honeypot cannot amplify reflection attacks. |

A connection refused by a limit is closed straight away. It is counted in the
listener's metrics, and refusals are logged at most every few seconds.

## Validation errors

Errors name the exact location of the problem:

```console
$ honeypot config validate bad.yaml
error: bad.yaml is invalid:
  honeypots.0.limits.idle_tmeout_seconds: Extra inputs are not permitted
```

The exit code is `2` for invalid configuration and `0` when the configuration is
valid.
