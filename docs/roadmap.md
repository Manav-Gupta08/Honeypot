# Roadmap

Development proceeds in phases. Each phase ends with a runnable platform, passing
tests and updated documentation. An item is checked only when it meets the definition
of done below.

## Definition of done

A feature is complete only when:

- it is implemented,
- its configuration is validated,
- errors are handled,
- its security requirements are met,
- its automated tests pass,
- it is documented, including its limitations,
- it works when integrated into the platform.

A protocol is not supported just because its port is open. It must implement
protocol-aware behaviour and pass protocol and integration tests.

## Phases

| Phase | Scope | Status |
|---|---|---|
| 1 | Core engine, configuration, plugin interface, event schema | Done |
| 2 | Networking framework, connection manager, HTTP honeypot | Done |
| 3 | SSH, Telnet, FTP and DNS | Done |
| 4 | Database honeypots | Done |
| 5 | Email, file-sharing and remote-management services | Done |
| 6 | IoT and messaging protocols | Done |
| 7 | Industrial control systems | Done |
| 8 | Cloud and infrastructure deception | Done |
| 9 | Malware collection and static analysis | Done |
| 10 | Behaviour analysis and threat intelligence | Done |
| 11 | Dashboard and investigation management | Planned |
| 12 | Distributed deployment | Planned |
| 13 | High-interaction environments | Planned |
| 14 | Client honeypots | Planned |
| 15 | Security audit, optimisation, documentation, stable release | Planned |

## Implementation checklist

### Phase 1: platform core

- [x] Package layout, build configuration and locked dependencies
- [x] Exception hierarchy and shared text utilities (escaping, truncation)
- [x] Configuration models with strict validation and path resolution
- [x] YAML loader with duplicate-key detection and size limit
- [x] Event schema 1.0: envelope, 13 event types, validated payloads
- [x] Event pipeline: bounded queue, de-duplication, enrichment, batching, retries
- [x] Sinks: console, JSON Lines, SQLite
- [x] SQLite storage with migrations and a read-only reader
- [x] Session manager
- [x] Plugin contract, metadata validation and settings validation
- [x] Plugin discovery: built-in plugins and entry points
- [x] Dependency ordering and failure isolation
- [x] Engine lifecycle, health checks and status file
- [x] Command-line interface
- [x] Unit tests for each component

### Phase 2: networking and HTTP

- [x] TCP listener: limits, timeouts, byte limits, TLS
- [x] UDP listener: flows, rate limiting, amplification guard
- [x] Admission control: global and per-source limits, token bucket, bounded state
- [x] `NetworkHoneypot` base class
- [x] HTTP/1.1 server on h11: keep-alive, pipelining, `100-continue`, limits
- [x] Application profiles: `nginx-default` (level 1), `wordpress` (level 2)
- [x] Credential capture: forms, HTTP Basic authentication, XML-RPC
- [x] Upload recording with hashing
- [x] Web attack detection rules with evidence
- [x] Reconnaissance, proxy probe and scanner detection
- [x] Integration tests over real sockets, including TLS
- [x] Security tests: ReDoS, output escaping, no outbound activity
- [x] End-to-end test of the command-line program
- [x] Container image, compose file and continuous integration

### Phase 3: remote access and core infrastructure protocols

- [x] SSH (level 2 authentication capture, then a level 3 simulated shell)
- [x] Telnet with the same shell model as SSH
- [x] FTP with credential capture and upload recording
- [x] DNS over UDP and TCP, with the amplification guard enforced
- [x] Shared simulated filesystem and command model for level 3
- [x] More HTTP profiles: an admin panel, a router login page and an API gateway
- [x] Event schema 1.1: client identification and DNS query events

### Phase 4: database honeypots

- [x] Per-source decoy data with storage quotas and bounded source tracking
- [x] SQL lexer, parser and engine shared by the MySQL and PostgreSQL dialects
- [x] MySQL 5.7: handshake, TLS, native and clear-text authentication, text and
      binary protocols, `information_schema` and `mysql` tables
- [x] PostgreSQL 13: startup, TLS, password, `md5` and SCRAM authentication, simple
      and extended query protocols, `COPY`, `pg_catalog` for `psql`
- [x] Redis 5.0: RESP and inline requests, strings, lists, hashes and sets, server
      commands
- [x] MongoDB 6.0: `OP_MSG` and `OP_QUERY`, SCRAM authentication, CRUD, aggregation
      and administration commands
- [x] Elasticsearch 7.17: REST API for indices, documents, search, aggregations and
      the cluster, with optional HTTP Basic authentication
- [x] Detection of file access, command execution, rogue replication, module, UDF
      and script loading, configuration changes, account changes and ransom notes
- [x] Enumeration of schemas, users, keys, indices and server information
- [x] Event schema 1.2: database query events

### Phase 5: email, file sharing and remote management

- [x] SMTP: `AUTH`, `STARTTLS`, message recording with attachment hashes and links,
      relay and mailbox probe detection, Exim, `STARTTLS` and smuggling detection
- [x] Event schema 1.3: the `email.received` event
- [x] POP3 and IMAP with decoy mailboxes and read recording
- [x] SMB 2.0.2 and 2.1: NTLM login capture with crackable hashes, decoy shares with
      per-connection changes, file transfer recording, named pipes, share listing
      over RPC, and detection of service control, scheduler, user and registry
      interface binds
- [x] Event schema 1.3: the `domain`, `workstation` and `credential_hash` fields of
      `authentication.attempt`
- [x] RDP: connection requests, NTLM login capture through CredSSP with crackable
      hashes, client settings and BlueKeep scan detection
- [x] VNC: password capture with crackable hashes, the authentication bypass, and an
      empty desktop that records keystrokes and clipboard text

### Phase 6: IoT and messaging protocols

- [x] MQTT 3.1, 3.1.1 and 5.0: a broker with decoy smart home devices that records
      logins, subscriptions and messages, recognises topic enumeration, device
      takeover, firmware updates and download commands, and relays nothing
- [x] CoAP: a device with readable and writable resources that records requests and
      uploads, recognises discovery, device control, firmware updates, download
      commands and proxy requests, and splits long replies to limit amplification
- [x] UPnP and SSDP: a home router that records searches and SOAP calls, accepts port
      mappings without forwarding anything, and recognises proxy mappings, command
      injection, callback abuse and libupnp exploits
- [x] Device web interfaces: a router, an IP camera and a NAS with default passwords
      that record logins, changed settings and uploads, recognise known device
      exploits, and run injected commands in the simulated shell
- [x] Embedded Linux system profile, with a shell and tools that act like BusyBox's

### Phase 7: industrial control systems

- [x] Device profiles in YAML and a simulated process that every protocol shows, with
      changes kept for each source address
- [x] Modbus/TCP: reading, writing, diagnostics and identification, with detection of
      writes, listen only mode, restarts, UMAS and scans
- [x] S7comm: variables, system status lists, program blocks, stop and start, the clock
      and passwords, with loaded blocks recorded by hash
- [x] BACnet/IP: discovery, properties, priority arrays, restarts and communication
      control, with replies that stay within the amplification guard

### Phase 8: cloud and infrastructure deception

- [x] Canary tokens, planted by the operator or issued by honeypots, recognised in the
      events of every honeypot
- [x] Event schema 1.4: the `canary.triggered` event
- [x] Cloud metadata services of AWS, Google Cloud and Azure with made-up credentials
- [x] S3: decoy buckets, signature checks with keys that other decoys issued, and detection
      of enumeration, deletion, ransom notes and encryption by the attacker
- [x] Docker Engine API: containers whose commands run in the simulated shell, builds, file
      transfer, and escapes that lead to a simulated host
- [x] Kubernetes API server and kubelet that work with `kubectl`: workloads, watches, logs,
      `exec`, secrets, service account tokens and roles
- [x] Detection of container escapes, miners, persistence and privilege escalation
- [x] Alpine and Debian container system profiles

### Phase 9: malware collection and static analysis

- [x] Collection of uploads, mail attachments and files written by commands and database
      statements, from every honeypot that receives files
- [x] SFTP and input for commands in the SSH honeypot
- [x] Quarantine: encoded storage by hash, limits, duplicates, retention
- [x] Static analysis in a locked-down process for each file: type, ELF, PE, archives,
      encoded parts of scripts and indicators of compromise
- [x] YARA rules, built in and from the operator, families and verdicts with evidence
- [x] Relations between samples
- [x] Event schema 1.5: the `sample.collected` event
- [x] `honeypot samples` commands
- [ ] Dynamic analysis in a separate, isolated system (depends on phase 13)

### Phase 10: behaviour analysis and threat intelligence

- [x] Investigations: sessions of every protocol linked by what they share, with reasons and
      a confidence, and never by an address alone
- [x] Behaviours, from reconnaissance and password guessing to command sequences, use of
      stolen credentials and tampering with devices
- [x] Mapping to MITRE ATT&CK for enterprise and industrial control systems, with observed
      and suspected techniques kept apart
- [x] Scores that list each factor and the events behind it, with adjustable weights
- [x] Lookups at VirusTotal, AbuseIPDB and GreyNoise, limited to what the operator shares
- [x] Feeds from AlienVault OTX, MISP and TAXII 2.1 servers, compared locally
- [x] Cached answers, and limits of the services kept across runs
- [x] Export as STIX 2.1
- [x] `honeypot investigations` and `honeypot intelligence` commands
- [ ] Publishing to MISP and TAXII servers

### Later phases

- [ ] Phase 11: management API with authentication, role-based access control and
      audit logging; dashboard and investigation workflow
- [ ] Phase 12: sensor-to-collector event forwarding, central management,
      PostgreSQL and search backends
- [ ] Phase 13: level 4 environments in disposable, network-isolated VMs
- [ ] Phase 14: client honeypots for crawling suspicious URLs in isolation
- [ ] Phase 15: external security review, performance work, stable 1.0 release

## Cross-cutting work

- [ ] Performance test suite: concurrent connections, event throughput, memory
- [ ] Process isolation for plugins
- [ ] Configuration reload without restart
- [ ] Packaged releases
