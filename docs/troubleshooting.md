# Troubleshooting

## Startup

**`error: <file> is invalid:` followed by a list of keys**

: The configuration failed validation. Each line names the key and the problem.
  `Extra inputs are not permitted` means a misspelled or unsupported key.

**`unknown plugin 'name' (available: ...)`**

: The `plugin:` value does not match an installed plugin. `honeypot plugins list`
  shows what is installed. If a third-party plugin is missing, the list also shows
  why it could not be loaded.

**`cannot listen on HOST:PORT/tcp: Address already in use`**

: Another process uses the port. Find it with `ss -ltnp 'sport = :PORT'`.

**`cannot listen on HOST:PORT/tcp: Permission denied`**

: Ports below 1024 need privileges. Do not run as root. Use a high port and forward
  to it, as described in [installation](installation.md#ports-below-1024).

**`cannot listen ...: Cannot assign requested address`**

: The `host` is not an address of this machine. Use `0.0.0.0` or `::` for all
  interfaces, or an address shown by `ip addr`.

**`cannot listen on ...:53/udp: Address already in use`**

: On Ubuntu, `systemd-resolved` holds port 53 on `127.0.0.53`. Listen on a specific
  public address, or disable its stub listener. See
  [DNS deployment](protocols/dns.md#deployment).

**`no honeypot could be started (...)`**

: Every enabled instance failed. The message lists each failure. The process exits
  with code 1.

**`honeypot X failed to start: ...` while others keep running**

: One instance failed and was isolated. Instances that depend on it are skipped. The
  engine then reports unhealthy, and `honeypot health` exits with 1, until the
  configuration is fixed and the sensor restarted.

**TLS: `file not found` for a certificate or key**

: Relative TLS paths are resolved against the configuration file's directory, not
  the current directory.

## Running

**Connections are closed immediately**

: The admission limits refused them. The log shows
  `refused N connection(s) because of connection limits (latest from IP: reason)`.
  The reason is one of:
  - `total_limit` (`max_connections`),
  - `source_limit` (`max_connections_per_source`),
  - `rate_limit` (`connection_rate_per_source` and `connection_burst_per_source`).

  Load tests from a single address hit the per-source limits first.

**`dropped N event(s): ...`**

: The event queue was full. The sinks are slower than the incoming events. Increase
  `telemetry.queue_size`, or move file sinks to faster storage. Dropped events are
  also counted in the status file under `pipeline.dropped`.

**`sink X write failed (attempt n of m)`**

: A sink failed temporarily, for example because the disk was full or the database
  was locked by another writer. The batch is retried with backoff. After the last
  attempt, the batch is counted as failed for that sink. Other sinks still receive
  it.

**`engine is unhealthy: name=failed`**

: A plugin's listeners stopped serving, or a plugin failed. Check the earlier log
  lines for that instance.

**Requests get `431 Request Header Fields Too Large` or `413 Payload Too Large`**

: The HTTP limits `max_header_bytes` and `max_body_bytes` were exceeded. The
  request is still recorded: an oversized body as a `request.received` event with
  `body_truncated` set, and an oversized header block as a `protocol.violation`.

**SSH clients warn that the host key has changed**

: Without `host_key_directory`, the SSH honeypot creates new keys at every start.
  Set it to a directory under the state directory so the keys are kept.

**FTP logins work but `LIST`, `RETR` and `STOR` hang or fail**

: Passive data connections cannot reach the sensor. Publish the `passive_ports`
  range as well as the control port, and set `passive_address` to the address
  clients connect to when the sensor is behind NAT or in a container.

**An SSH session closes in the middle of an `scp` upload**

: The connection reached `limits.max_bytes_per_session`. Raise it for the SSH
  instance to receive larger files.

## Inspecting data

**`error: database not found: var/honeypot.db`**

: The `sessions` and `events` commands read `var/honeypot.db` relative to the
  current directory by default. Pass `--database PATH`, or
  `--config FILE` to use the SQLite sink of a configuration.

**`database ... has schema version N; this version of Honeypot reads schema version M`**

: The database was written by a different version. Use the matching version to read
  it.

**Odd sequences such as `\x1b[` or `‮` in output**

: This is intended. Control characters and bidirectional overrides from attackers are
  escaped before display, so they cannot change your terminal or hide text. The raw
  values are kept in the JSON Lines file and the database.

## Health checks

**`honeypot health` reports `status is stale`**

: The status file has not been updated within `--max-age` seconds. The engine is
  stopped or stuck, or `health.interval_seconds` is longer than `--max-age`. Keep
  `--max-age` at least twice the interval.

**`status file not found`**

: `health.status_file` is not set in the configuration, or the paths differ. Relative
  paths in the configuration are resolved against the configuration file's
  directory.

**Container stays `starting` or becomes `unhealthy`**

: Run `docker logs <container>`. The most common causes are an invalid mounted
  configuration, or a `/var/lib/honeypot` volume that UID 10001 cannot write to.
