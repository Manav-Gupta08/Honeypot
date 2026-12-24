# Testing

All tests run in local, controlled environments. They bind only to `127.0.0.1` and
never contact external hosts.

```console
$ uv run pytest                    # everything
$ uv run pytest tests/unit -q      # one suite
$ uv run pytest -k wordpress       # by name
```

pytest is configured to treat warnings as errors, so resource leaks and deprecations
fail the build.

## Suites

### Unit tests (`tests/unit`)

Pure logic, without sockets:

- configuration validation and loading, including duplicate keys, path resolution and
  limit consistency,
- event schema validation, truncation and address normalisation,
- the pipeline: batching, de-duplication, retries, drops, shutdown draining,
- session lifecycle,
- admission control and token buckets,
- plugin registry validation and dependency ordering,
- SQLite storage, migrations and read-only access,
- health status files,
- investigations: every link between sessions and what must not link them, behaviours,
  scores, and that every category in the documentation of the honeypots has a meaning,
- threat intelligence: what may be sent, limits, cached answers, STIX patterns and bundles,
- web attack detection (positive and negative cases for each rule family), form,
  multipart and XML-RPC parsing,
- profile loading, escaping and route matching, for every built-in profile,
- HTTP helpers such as path normalisation and keep-alive negotiation,
- the shell parser and interpreter: quoting, expansion, arithmetic, redirections,
  pipelines, loops, scripts, commands of several lines, limits and command tags, and the
  output of embedded systems,
- the simulated filesystem, system profiles, profile loading safety and credential
  rules,
- the DNS message codec, compression pointers, zones, wildcards and CNAME chains,
- the Telnet terminal and the bridge that runs asyncssh over a listener's
  connection,
- the shared database helpers: quotas, per-source state, glob and regular
  expression matching, candidate passwords, ransom note detection, framed reading,
  SCRAM and the MySQL handshake and password hashing,
- the SQL lexer, parser, engine and classification, run through the MySQL and
  PostgreSQL dialects, and PostgreSQL's message codec, types and `COPY ... PROGRAM`
  shell,
- the IMAP tokenizer and sequence sets, and decoy mailboxes,
- NTLM messages (MD4 and NTLMv2 against the published test vectors, and against an
  independent NTLM client) and SPNEGO tokens, including those that offer Kerberos
  first, and the settings of the imitated Windows host,
- SMB's DCE/RPC binds, calls and fragments, the share trees with their quotas and
  renames, wildcards and settings,
- RDP's connection requests, client settings and CredSSP messages, including
  malformed ones, and VNC's version negotiation, authentication answers, pixel
  formats and keyboard handling,
- MQTT's packets, properties, topic filters and matching, and its detection rules,
- CoAP's messages, options, blocks and resource filters, and its detection rules,
- SSDP and SOAP messages, the UPnP router's descriptions, actions and port mappings,
  and its detection rules,
- the device web interface's pages and forms, its exploit table, its detection rules
  and the camera's picture,
- the industrial process and the validation of device profiles, the Modbus, S7comm and
  BACnet codecs with malformed messages, and each device's functions, error codes,
  passwords and detections,
- canary tokens: planted and issued ones, how they are found and how reports are bounded,
- containers: the rules that judge them, the ways out to the simulated host, quotas and
  tar archives,
- the formats of Kubernetes: JSON, YAML and protocol buffers with malformed messages,
  patches, selectors, tables and WebSocket frames,
- RESP and the Redis keyspace, BSON, the MongoDB wire format, queries, projections
  and updates, and Elasticsearch's indices, queries, sorting, source filtering and
  aggregations,
- file types, ELF and PE details, archives of every supported format with damaged and
  hostile ones, indicators and their checksums, the YARA rules with samples that match and
  harmless files that do not, verdicts and reports,
- the quarantine: encoding, permissions and damaged files,
- which files a simulated filesystem reports as written,
- that the shipped configuration files are valid.

### Integration tests (`tests/integration`)

Real sockets on loopback:

- **TCP listener:** lifecycle events, idle and session timeouts, byte limits, handler
  failures, per-source limits, shutdown, port conflicts and TLS.
- **UDP listener:** flows, idle expiry, amplification limiting, rate limiting and
  handler failures.
- **Engine:** event delivery, failure isolation, skipped dependents, status file.
- **HTTP honeypot:**
  - profile responses, `HEAD`, keep-alive, pipelining, HTTP/1.0,
  - malformed and incomplete requests, header and body limits, `100-continue`,
  - login capture for forms, multipart forms, XML-RPC and Basic authentication,
  - exploit and reconnaissance detection, path traversal handling,
  - uploads, HTTPS,
  - the `phpmyadmin`, `router` and `api-gateway` profiles, including JSON logins.
- **SSH honeypot** with a real SSH client (asyncssh): algorithms, password and key
  authentication, interactive and non-interactive sessions, `scp` uploads, SFTP, input for
  commands, port forwarding, capture-only mode and persistent host keys.
- **Telnet honeypot:** option negotiation, logins, echo, line editing and byte 255.
- **FTP honeypot** with the standard library's `ftplib`: logins, passive transfers,
  uploads and their limit, the anonymous root, active mode and `SITE` attacks.
- **SMTP honeypot** with the standard library's `smtplib` and raw sockets: messages,
  attachments and links, dot-stuffing, size limits, relay tests, mailbox lookups,
  `AUTH` and `STARTTLS`, command order and the Exim, `STARTTLS` and smuggling
  detections.
- **POP3 and IMAP honeypots** with `poplib`, `imaplib` and raw sockets: logins and
  their recording, mailboxes, listing, search, fetch and flags, `DELE` and `EXPUNGE`,
  read-only mailboxes, literals, state and size limits, `STLS` and `STARTTLS` and the
  injection detection.
- **SMB honeypot** with the smbprotocol client and raw packets: NTLM logins with
  hash verification and recovered passwords, browsing, reading, uploads, deletes and
  renames, read-only shares, the upload quota, anonymous sessions, share listing
  over the server service, refused RPC interfaces, SMB1 negotiation, NetBIOS session
  requests, clients that offer Kerberos first and malformed messages.
- **RDP honeypot** with raw packets, TLS and an independent NTLM client: connection
  requests and cookies, NLA logins with hash verification and recovered passwords,
  the logon failure code, SPNEGO and clients that offer Kerberos first, required NLA,
  the settings of clients without NLA, BlueKeep scans, TLS handshake failures and
  malformed messages.
- **VNC honeypot** with raw packets and an independent DES implementation of VNC
  authentication: logins, hashes and recovered passwords, protocol versions 3.3, 3.7
  and 3.8, the authentication bypass, the open server, screen updates in RRE and raw
  encoding, keystrokes, clipboard text and malformed messages.
- **MQTT honeypot** with the paho-mqtt client and raw packets: logins and their
  refusal, MQTT 3.1, 3.1.1 and 5.0, retained and `$SYS` messages, publishing at every
  QoS, subscription failures and quotas, that no message reaches another client,
  device takeover detection, large messages and malformed packets.
- **CoAP honeypot** with the aiocoap client and raw datagrams: discovery, reading and
  changing resources, transfers in blocks both ways, the amplification guard,
  retransmissions, every error code, proxy requests and malformed messages.
- **UPnP honeypot** with raw datagrams and HTTP requests: searches, the amplification
  guard, following the description, port mappings, subscriptions, router exploits and
  malformed messages.
- **Device web interface honeypot** with HTTP requests in the format of the real
  exploits: logins and sessions, changes kept for each source address, uploads and
  downloads, the login bypass, and for each known exploit that the vulnerable device
  runs the command and another device does not.
- **Modbus honeypot** with the pymodbus client and raw packets: reading, writes that
  change the process and last for the source address, identification, listen only mode and
  malformed messages.
- **S7comm honeypot** with the python-snap7 client and raw packets: variables, status
  lists, the clock, stop and start, copying and loading blocks and their limit, passwords,
  refused addresses, messages in parts and malformed ones.
- **BACnet honeypot** with the bacpypes3 client and raw datagrams: discovery, reading,
  writes with priorities, the amplification guard, passwords, silencing the device, routed
  and forwarded messages, broadcast management and malformed ones.
- **Cloud metadata honeypot** with HTTP requests: the three providers, session tokens,
  required headers, and stolen keys recognised on other honeypots.
- **S3 honeypot** with boto3 and raw requests: signatures in headers and addresses, keys
  that other honeypots issued, public and private buckets, listing in pages, ranges,
  copies, quotas and detections.
- **Docker honeypot** with the Python client of Docker and raw requests: containers, `exec`
  and `attach`, pulls, builds, file transfer, escapes to the host and limits.
- **Kubernetes honeypot** with the Python client of Kubernetes and raw requests: reading,
  creating, patching, watching and deleting, workloads, logs, `exec` over WebSockets,
  tokens, access without anonymous rights, the kubelet, TLS and limits.
- **DNS honeypot** over UDP and TCP: answers, CNAME chains, negative answers,
  wildcards, EDNS, truncation, the amplification guard, zone transfers and malformed
  queries.
- **Database honeypots** with the real client libraries: PyMySQL for MySQL, psycopg
  for PostgreSQL, redis-py for Redis, PyMongo for MongoDB and plain HTTP for
  Elasticsearch. They cover logins and their recording, queries and per-source
  data, created accounts, file, command and module attacks, ransom notes, prepared
  statements, transactions, `COPY`, TLS and clients speaking the wrong protocol.
- **Files written by commands** and database statements on every honeypot with a simulated
  system or files.
- **Malware collection:** the analysis process and what it may still do, processes that
  fail, hang, answer nonsense or need too much memory, and the collector with its limits,
  duplicates, retention, restarts and shutdown.
- **Threat intelligence services**, played by a local HTTP server: lookups, feeds in several
  pages, wrong keys, redirects, pauses, broken and oversized answers.
- **Command line:** every command, its output and its exit codes.

### Security tests (`tests/security`)

- **ReDoS:** every regular expression the detection code uses is run against long
  adversarial inputs built from fragments of the pattern itself. Each search must
  finish within a time budget, and detection over a maximal request must stay fast.
- **Output escaping:** terminal escape sequences, line breaks, Unicode line
  separators and bidirectional overrides in attacker input must not reach the
  console, text logs, JSON Lines or command output unescaped.
- **Samples:** the patterns of the analysis are part of the ReDoS tests, and addresses in
  samples are never resolved or contacted.
- **No outbound activity:** requests carrying SSRF, RFI, proxy and JNDI payloads must
  cause no name resolution and no outbound connection. The same holds for network
  commands in the simulated shell, and for SSH, FTP, DNS, mail, SMB, RDP, VNC,
  MQTT, CoAP, UPnP, device web interface, Modbus, S7comm, BACnet and cloud sessions that ask
  for forwarding, active mode, recursion, mail relaying, proxying, callbacks, shares, servers,
  devices or images elsewhere, or that type, paste or publish commands that fetch URLs. The
  engine and the honeypots do not import the code for threat intelligence.

### End-to-end tests (`tests/end_to_end`)

These run `python -m honeypot run` as a separate process with a real configuration:

1. wait until `honeypot health` reports healthy,
2. send a WordPress login and a reconnaissance request,
3. stop the process with SIGTERM and check that it exits cleanly,
4. check the results through the JSON Lines file and the `sessions` and `events`
   commands.

A second test runs Telnet, SSH and DNS the same way. It logs in, runs commands and sends a
query, and checks that host keys were written to the configured directory. A third runs SSH
with malware collection and a YARA rule of the operator, uploads files, and checks them with
the `samples` commands. A fourth attacks SSH, cloud metadata and S3, using stolen
credentials, and checks that `investigations` makes one investigation of it.

## Writing tests

- Use the fixtures in `tests/conftest.py` (`recorder`, `sessions`, `tcp_service`,
  `udp_service`) and the helpers in `tests/helpers.py`:
  - `RecordingSink`,
  - `exchange` to send bytes and read the reply,
  - `wait_for` to poll a condition,
  - `make_event`.
- `RunningPlugin` in `tests/integration/conftest.py` checks after every test that the
  content a honeypot handed over matches the size and hash in its event, unless the event
  says it was truncated.
- Samples for tests are built in `tests/samples.py`. They look like malware to the rules,
  but do nothing. Do not add real malware.
- Use port `0` and read the bound port from the listener, so that tests never
  collide.
- Stop the engine before inspecting a `RecordingSink`. Stopping drains the pipeline,
  so every event has been delivered.
- Add a regression test with every bug fix.

## Not yet covered

Performance tests (concurrent connection load, event throughput, memory use under
attack) are planned. See the [roadmap](roadmap.md).
