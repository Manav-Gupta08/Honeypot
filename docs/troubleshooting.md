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

**`honeypot 'a' (x) and honeypot 'b' (y) both listen on HOST port PORT/tcp`**

: Two listeners of the configuration use the same address, port and transport.
  Give each its own port. A plugin with two TCP protocols, such as SMB, needs one
  listen entry per protocol, each with its `protocol` key, as in
  [the SMB example](protocols/smb.md).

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

**`invalid column definition near ...` or `table db.name: ...` in `databases`**

: A decoy table of the MySQL or PostgreSQL honeypot could not be parsed. Column
  definitions are written as `CREATE TABLE` writes them in that server's dialect,
  for example `int(11) NOT NULL AUTO_INCREMENT PRIMARY KEY` for MySQL and
  `serial PRIMARY KEY` for PostgreSQL. Each row needs one value per column.

**`cannot load the certificate in DIR` or `cannot read key PATH`**

: The `key_directory` of the MySQL or PostgreSQL honeypot holds files the honeypot
  cannot read or did not write. Remove them to have new ones generated, or make the
  directory readable by the honeypot's user.

**`YARA-X cannot compile rules here: ...`**

: The system forbids programs to generate machine code, which YARA-X does with its rules.
  With systemd, set `MemoryDenyWriteExecute=no` for the service. Or turn off
  `collection.analysis.enabled`, which keeps files without analysing them.

**`invalid YARA rules in FILE`**

: The message shows the place in the rule. Rules that use modules or variables that YARA-X
  does not have, or `include`, cannot be used. Remove the file or the rule.

**`cannot create quarantine DIR` or `quarantine DIR is not writable`**

: The user that runs the sensor needs a directory it can write to. In the container and
  under systemd, only directories below `/var/lib/honeypot` are writable.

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

**Mail clients refuse the `STARTTLS` or `STLS` of the mail honeypots**

: The certificate is self-signed and names `hostname`, so clients that verify
  certificates refuse it. Scanners and bots usually do not verify. Set
  `key_directory` so that the same certificate is presented after a restart, or set
  `tls: false` to stop offering `STARTTLS` (SMTP, IMAP) or `STLS` (POP3).

**A POP3 or IMAP login succeeds but the mailbox is empty, or every login fails**

: Logins succeed only when a credential rule allows them, and by default none
  does: the honeypot only records credentials. Add a rule such as
  `{username: "*"}` to `credentials` to open the decoy mailbox. The `INBOX` is
  empty if `messages` is set to an empty list.

**Windows cannot open the shares of the SMB honeypot**

: Accepted SMB logins are guest sessions without signing, which recent Windows
  versions refuse by default. The login is still recorded. Browse the shares with a
  client that accepts guest sessions instead, such as the smbprotocol Python library.
  See [client compatibility](protocols/smb.md#client-compatibility).

**SMB logins are refused, or recorded with a null password**

: SMB clients never send the password. The honeypot records the NTLM answer in
  `credential_hash` and records the password only when it is among the passwords it
  checks. A login is accepted only when a credential rule allows it: use
  `{username: "*", password: "*"}` to accept every login. See
  [SMB logins](protocols/smb.md#logins).

**Remote Desktop clients cannot log in to the RDP honeypot**

: The RDP honeypot refuses every login. Clients that use Network Level
  Authentication report a failed logon; others report a connection error after
  sending their settings. The username, the NTLM answer and the settings are still
  recorded. See [RDP behaviour](protocols/rdp.md#behaviour).

**Scanners report that the RDP honeypot does not require NLA**

: `require_nla` is false by default, so that clients without NLA get as far as
  sending their settings, where BlueKeep scans show. Set it to true to refuse them,
  as Windows does by default.

**VNC logins are refused, or recorded with a null password**

: VNC clients never send the password. The honeypot records the challenge and answer
  in `credential_hash` and records the password only when it is among the passwords
  of the credential rules or the common passwords it checks. A login is accepted only
  when a credential rule allows it: use `{username: "*", password: "*"}` to accept
  every password. Only the first 8 characters of a password count. See [VNC
  logins](protocols/vnc.md#logins).

**MQTT clients are disconnected after about a minute**

: The connection was idle for `limits.idle_timeout_seconds`, 60 seconds by default.
  MQTT clients send a ping only once per keep-alive interval, which is often also 60
  seconds. Raise the MQTT instance's idle timeout, as the example configuration does.

**An MQTT client does not receive what another client published**

: The MQTT honeypot never passes messages between clients, so that it cannot relay a
  botnet's commands. A client receives its own messages and the decoy retained
  messages. See [the MQTT honeypot](protocols/mqtt.md).

**A CoAP upload is slow, or a CoAP request gets no answer**

: For UDP, the rate limits count datagrams, and an upload in blocks sends many. Raise
  `limits.connection_rate_per_source` and `limits.connection_burst_per_source` of the
  CoAP instance, as the example configuration does. A very short request may also get
  no answer the first time because of the amplification guard; clients repeat it.
  See [the CoAP honeypot](protocols/coap.md#the-amplification-guard).

**UPnP programs on the network do not find the router**

: They search by multicast, which the honeypot does not receive. It answers searches
  sent to its own address. If a client finds the router but cannot read its
  description, set `advertised_address` to an address the client can reach. See
  [discovery](protocols/upnp.md#discovery).

**Settings changed in the device web interface are gone from another computer**

: Each source address has its own copy of the device, so nobody sees what others
  changed. Restarting the honeypot resets all of them. See [the device web interface
  honeypot](protocols/device-web.md#changes).

**A value written over Modbus, S7comm or BACnet does not stay or is not seen elsewhere**

: Measurements are computed, so what is written over them is replaced at once; write a
  setpoint or a switch instead. Changes are seen only by the source address and over the
  protocol that made them. See [the process](device-profiles.md#the-process).

**A BACnet program finds no device, or misses some values**

: It searches by broadcast, which may not reach the honeypot: add the device by its
  address. If values are missing, raise `limits.connection_rate_per_source` and
  `limits.connection_burst_per_source` of the BACnet instance, as the example
  configuration does, because every request counts as one datagram. See [the BACnet
  honeypot](protocols/bacnet.md).

**An S7 client cannot connect**

: The controller answers in rack 0 at slot 2 or 0 only. Programming software for S7-1200
  and S7-1500 controllers speaks S7comm-plus, which is not supported. See [the S7comm
  honeypot](protocols/s7comm.md#behaviour).

**`kubectl` reports `certificate signed by unknown authority`**

: The certificate is generated by the honeypot. Pass `--insecure-skip-tls-verify`, as
  attackers do, or set `tls: false` and use an `http://` address for a test.

**`kubectl exec` fails with `error dialing backend`**

: Versions of `kubectl` before 1.31 use the SPDY protocol, which is not supported. The
  command is recorded all the same. See [the Kubernetes
  honeypot](protocols/kubernetes.md#limitations).

**`docker build` fails**

: Current clients build with BuildKit, which is not supported. Set `DOCKER_BUILDKIT=0`. See
  [the Docker honeypot](protocols/docker.md#limitations).

**A stolen credential was used, but there is no `canary.triggered` event**

: Issued tokens are remembered until the sensor stops, and only by the sensor that issued
  them. Tokens in uploaded files, in encoded text or beyond the length limits of an event
  are not found. See [canary tokens](canary-tokens.md).

**A VNC viewer shows a screen of one colour**

: That is the desktop: nothing on it reacts. What is typed on it and pasted to it is
  recorded. See [what is recorded](protocols/vnc.md#what-is-recorded).

**The MySQL client refuses to log in with `mysql_clear_password`**

: Clients send clear-text passwords only when told to, for example with
  `--enable-cleartext-plugin`. Clients and bots that do not are refused. Use
  `mysql_native_password` to let every client log in, at the cost of recording
  only the passwords that are among the ones checked.

**Database logins are recorded with a null password**

: MySQL's native authentication, PostgreSQL's `md5` and `scram-sha-256`, and
  MongoDB's SCRAM never send the password. It is recorded only when it is among
  the passwords the honeypot checks. See
  [database logins](events.md#database-logins). Use `auth_method: password` for
  PostgreSQL or `auth_plugin: mysql_clear_password` for MySQL to record every
  password.

**MongoDB or PostgreSQL SCRAM logins fail although a rule allows any password**

: SCRAM requires the server to prove it knows the password. For PostgreSQL, a rule
  with `*` as its password therefore only lets in passwords that are among the ones
  checked; for MongoDB, such a rule defines no user at all. Add rules with exact
  passwords for the users that should get in.

**Changes an attacker made to the decoy data are gone**

: Decoy data lives in memory, so a restart resets it. When more source addresses
  than `max_tracked_sources` connect, the least recently seen one is forgotten and
  starts again from the configured data.

**An SSH session closes in the middle of an `scp` or SFTP upload**

: The connection reached `limits.max_bytes_per_session`. Raise it for the SSH
  instance to receive larger files. The same applies to SMB uploads; SMB also
  refuses writes beyond `max_upload_bytes` with `STATUS_DISK_FULL`.

**No samples are collected**

: Collection is off unless `collection.enabled` is `true`. Files that attackers download
  with `wget` or `curl` in the simulated shell never arrive, because the honeypot connects
  to nothing. Files larger than `collection.max_sample_bytes` are left out. See [what is
  collected](malware-collection.md#what-is-collected).

**`N sample(s) not kept: ...`**

: The reason follows: a limit of the [quarantine](malware-collection.md#the-quarantine) was
  reached, or too many files were waiting. The files are still recorded as events. Raise the
  limit, delete samples or set `retention_days`.

**`cannot analyse sample ...`**

: The analysis took too long, needed too much memory or failed. The sample is kept, with
  `analysis: failed` in its event. Raise `analysis.timeout_seconds` or `analysis.memory_mb`,
  then run `honeypot samples rescan`.

## Inspecting data

**`error: database not found: var/honeypot.db`**

: The `sessions`, `events` and `investigations` commands read `var/honeypot.db` relative to
  the current directory by default. Pass `--database PATH`, or
  `--config FILE` to use the SQLite sink of a configuration.

**`no samples have been collected in DIR`**

: The `samples` commands look in `var/quarantine` below the current directory. Pass
  `--directory`, or `-c FILE` to use the quarantine of a configuration.

**`honeypot investigations list` shows nothing, or `no investigation ID in this period`**

: The commands look at the last 24 hours unless `--since` says otherwise, for example
  `--since 7d` or `--since all`.

**Sessions that belong together are in separate investigations, or unrelated ones in one**

: `honeypot investigations show ID` lists the reason for every link. Raise or lower
  `burst_seconds`, `window_hours` and `max_shared_sources` in the [section
  `investigations`](configuration.md#investigations), and pass the file with `-c`. Behind a
  proxy or address translation, every session has the same source address. See [which
  sessions belong together](investigations.md#which-sessions-belong-together).

**`... was not sent to any service: ...`, or `nothing known; no service may be sent ...`**

: The rules for [what is sent](threat-intelligence.md#what-is-sent-and-what-never-is) kept
  the value here, or its type is not in the `share` list of any service.

**`the limit of N requests per ... is reached`, or `the service asked for a pause`**

: Wait for the time given, or set `limits` of the service to those of your plan. Answers
  that are here already are still shown.

**`cannot reach the service: ...`**

: The machine may not connect to it. A firewall that blocks the sensor's outbound traffic
  blocks these commands too if they run there. [Use another
  machine](deployment.md#analysing-on-another-machine) rather than opening it.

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
