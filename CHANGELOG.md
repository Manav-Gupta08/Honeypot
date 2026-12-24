# Changelog

All notable changes to this project are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- SSH honeypot that looks like OpenSSH on Ubuntu. It records client software,
  passwords, public key fingerprints and port forwarding requests, and gives allowed
  logins a simulated shell, remote commands and `scp` uploads. Host keys can be kept
  across restarts.
- Telnet honeypot with option negotiation, a Linux login prompt and the simulated
  shell.
- FTP honeypot that looks like vsftpd: anonymous and user logins, passive transfers,
  uploads and downloads, and detection of FTP bounce and `SITE` command attacks.
  Active mode is refused.
- SMTP honeypot that looks like Postfix: `AUTH PLAIN` and `AUTH LOGIN` capture,
  `STARTTLS`, and a record of every message with its headers, text preview, links and
  attachment hashes. It recognises open relay tests, mailbox harvesting and `VRFY`,
  Exim string expansion, commands injected before `STARTTLS` and SMTP smuggling. It
  never delivers, relays or bounces a message.
- POP3 and IMAP honeypots that look like Dovecot: `USER`/`PASS`, `AUTH` and `LOGIN`
  capture, `STLS` and `STARTTLS`, and decoy mailboxes with listing, search, fetch and
  flags for the logins the credential rules accept. Each message a client reads is
  recorded as a download. Changes to a mailbox last for the connection only.
- SMB honeypot that looks like a Windows Server 2008 R2 file server speaking SMB
  2.0.2 and 2.1: NTLM login capture with the answers recorded in hashcat's formats
  and common passwords recovered, decoy shares that clients can browse, read, upload
  to, rename and delete in, with changes kept for the connection only, named pipes
  and share listing over the server service. It records file transfers and RPC
  interface binds, and recognises share enumeration and binds to the service control
  manager, the task schedulers, and the user and registry interfaces. SMB1-only
  clients are recorded and disconnected.
- RDP honeypot that looks like Windows Server 2019: it records connection requests
  with their cookies and, through CredSSP, the NTLM answers of Network Level
  Authentication in hashcat's formats, then refuses the login. Clients without NLA
  are read up to their settings, and requests for the `MS_T120` channel are reported
  as BlueKeep scans. NLA can be required, as on Windows.
- VNC honeypot speaking RFB 3.3, 3.7 and 3.8: VNC authentication with the challenge
  and answer recorded in John the Ripper's format and common passwords recovered, an
  open-server mode, and detection of the RealVNC authentication bypass. Accepted
  logins see an empty desktop, on which typed lines and clipboard text are recorded.
- MQTT honeypot that looks like Mosquitto, speaking MQTT 3.1, 3.1.1 and 5.0: logins,
  subscriptions and messages are recorded, retained messages from smart home devices
  and `$SYS` topics are served, and topic enumeration, commands to Tasmota, Shelly,
  Zigbee2MQTT and Home Assistant devices, firmware updates and download commands are
  recognised. Messages are delivered only back to the connection that sent them.
- CoAP honeypot: an IoT device with readable and writable resources, resource
  discovery and block-wise transfer. Requests and uploads are recorded, and
  discovery, device control, firmware updates, download commands, path traversal and
  proxy requests are recognised. Replies are split into blocks that fit the
  amplification guard.
- UPnP honeypot that looks like MiniUPnPd: SSDP discovery, and a device description,
  port mappings and event subscriptions over HTTP. Searches and SOAP calls are
  recorded, and proxy mappings, command injection, CallStranger callbacks and libupnp
  overflows are recognised. Nothing is forwarded.
- Device web interface honeypot: a router, an IP camera or a NAS with default
  passwords, whose settings each source address can change for itself. It recognises
  exploits of 13 well-known device flaws, the login bypass of Hikvision cameras, DNS
  changes, and firmware and configuration uploads, and runs injected commands in the
  simulated shell.
- Modbus/TCP honeypot: a controller with a simulated process that reacts to writes. It
  recognises writes, listen only mode, restarts, UMAS and scans for units, functions and
  addresses.
- S7comm honeypot that looks like a SIMATIC S7-300: variables, system status lists,
  program blocks, stop and start, the clock and an optional password. Loaded blocks are
  recorded by hash, passwords in clear text, and changes to the process or the program
  are recognised.
- BACnet/IP honeypot: a building controller with objects, priority arrays, restarts and
  communication control. Answers that exceed the amplification guard are replaced by an
  abort.
- Device profiles that describe an industrial device, its process and where Modbus,
  S7comm and BACnet have each value. Built in are `pump-station`, `water-treatment` and
  `air-handling`.
- Canary tokens: made-up values that the operator plants with `canary_tokens` in the
  configuration, or that honeypots issue while they run. The use of one on any honeypot is
  recorded with the address it was given to.
- Event schema 1.4: the `canary.triggered` event. Events of versions 1.0 to 1.3 are still
  read.
- Cloud metadata honeypot: the metadata service of an AWS, Google Cloud or Azure instance,
  which hands out made-up credentials.
- S3 honeypot: decoy buckets for each source address, checks of AWS signatures with the
  keys that the cloud honeypots issue, and detection of enumeration, deletion, access
  changes, ransom notes and encryption with a client's key.
- Docker honeypot: an open Docker engine whose containers run in the simulated shell, with
  `exec`, `attach`, builds and file transfer. It recognises container escapes, which lead to
  a simulated host, miners, swarm changes and disrupted containers.
- Kubernetes honeypot: an API server and a kubelet over HTTPS that work with `kubectl`, with
  workloads, watches, logs, `exec` over WebSockets, secrets, service account tokens and
  roles. It recognises new workloads, persistence, stolen secrets and privilege escalation.
- System profiles `alpine-container` and `debian-container`, and the shell commands
  `chroot`, `nsenter`, `unshare`, `fdisk` and `apk`.
- System profile `embedded-linux`, a MIPS device with BusyBox, on which the simulated
  shell and its tools act like BusyBox's. The shell also gained the commands
  `ifconfig`, `route`, `tftp` and `ftpget`, and runs commands of several lines, with
  here-documents, line by line.
- Event schema 1.3: the `email.received` event, and the `domain`, `workstation` and
  `credential_hash` fields of `authentication.attempt`. Events of versions 1.0 to 1.2
  are still read.
- DNS honeypot over UDP and TCP: authoritative answers for configured zones with
  wildcards, CNAME chains, negative answers and EDNS. It refuses recursion and zone
  transfers, recognises fingerprinting and open resolver probes, and truncates or
  suppresses UDP replies to stay within the amplification guard.
- Simulated Linux system shared by SSH, Telnet and FTP: system profiles, a per-session
  in-memory filesystem with quotas, and a bash-like shell with loops, arithmetic,
  redirections, pipelines and scripts. Commands are implemented in Python and tagged
  by intent. Nothing is executed on the host and nothing reaches the network.
- Credential rules that decide which logins succeed on SSH, Telnet, FTP and the
  database honeypots.
- HTTP profiles `phpmyadmin`, `router` and `api-gateway`, and JSON login capture.
- Event schema 1.1: `client.identified` and `query.received` events, and the
  `key_fingerprint` and `prompt` fields. Events of version 1.0 are still read.
- Dependency on asyncssh for the SSH protocol, which provides key exchange,
  encryption and authentication. It runs on connections accepted by the platform's
  own listener, so all limits and session events still apply.
- MySQL honeypot that looks like MySQL 5.7: native and clear-text authentication,
  TLS, text and binary protocols, prepared statements, `information_schema` and
  `mysql` tables, and detection of file access, user-defined functions, backdoor
  accounts and configuration changes.
- PostgreSQL honeypot that looks like PostgreSQL 13: password, `md5` and SCRAM
  authentication, TLS, the simple and extended query protocols, transactions,
  `COPY` and the `pg_catalog` that `psql` reads. `COPY ... PROGRAM`, file functions,
  native functions and `ALTER SYSTEM` are recorded and answered without touching the
  host.
- An SQL lexer, parser and engine shared by the MySQL and PostgreSQL honeypots, with
  joins, subqueries, grouping, unions, `VALUES`, common table expressions, arrays and
  `RETURNING`.
- Redis honeypot that looks like Redis 5.0, with strings, lists, hashes and sets, and
  detection of dump file abuse, rogue replication, module loading, Lua sandbox
  escapes and `MIGRATE`.
- MongoDB honeypot that looks like MongoDB 6.0: `OP_MSG` and `OP_QUERY`, SCRAM
  authentication, CRUD, aggregation and administration commands, and detection of
  server-side JavaScript, backdoor users and parameter changes.
- Elasticsearch honeypot that looks like Elasticsearch 7.17: the REST API for
  indices, documents, search, aggregations and the cluster, optional HTTP Basic
  authentication, and detection of scripts, snapshot repository abuse and cluster
  setting changes.
- Each source address gets its own copy of a database honeypot's data, within a
  storage quota, so attackers see their own changes and never each other's.
- Ransom note detection for the database honeypots.
- Event schema 1.2: the `database.query` event and `database:*` tags. Events of
  versions 1.0 and 1.1 are still read.
- Dependency on `cryptography` for the TLS certificates of the MySQL and PostgreSQL
  honeypots.
- Malware collection, off by default: files that attackers upload, write with commands or
  attach to mail are kept encoded in a quarantine with limits on number, size, source
  address and free disk space. `honeypot run --collect` turns it on without a configuration
  file.
- Static analysis of collected files, each in a locked-down process of its own: hashes, file
  type, ELF and PE details, import hashes, archives and encoded parts, indicators of
  compromise, 47 built-in YARA rules and the operator's own, and a verdict with its
  evidence.
- `honeypot samples` commands to list, show, export, delete, rescan and analyse files.
  Samples that contain each other or share imports, indicators or a source are shown as
  related.
- `honeypot investigations` commands that group recorded sessions of every protocol by what
  they share, give the reasons and the confidence for it, recognise behaviours, map them to
  MITRE ATT&CK 20.2, and score each investigation with an explanation of every point.
- Threat intelligence, off by default: lookups at VirusTotal, AbuseIPDB and GreyNoise, and
  feeds from AlienVault OTX, MISP and TAXII 2.1 servers, with cached answers, limits that
  are kept across runs, and rules for what may be sent. Only the new `honeypot intelligence`
  commands and `honeypot investigations show --enrich` connect to services, never the
  sensor.
- Export of investigations as STIX 2.1 bundles.
- The configuration sections `investigations` and `threat_intelligence`.
- Event schema 1.5: the `sample.collected` event. Events of versions 1.0 to 1.4 are still
  read.
- SFTP in the SSH honeypot, which current versions of `scp` use, on the simulated
  filesystem.
- Files sent to a command over SSH (`ssh host 'cat > x' < x`) reach the command and are
  recorded.
- Files that commands write in a simulated shell, and files that MySQL, PostgreSQL and Redis
  statements write or are refused to write, are recorded as `file.uploaded` events.

### Changed

- A plugin may declare the same protocol name once per transport, so one plugin can
  serve a protocol over both TCP and UDP.
- The container image and compose file publish the new services, and the compose
  memory limit is 1 GiB.
- The HTTP request loop is a base class that other plugins speaking HTTP, such as
  the Elasticsearch honeypot, build on.
- Login recording moved next to the credential rules, in a module shared by every
  honeypot that accepts logins. Logins name the database they target.
- Configurations in which two listeners would use the same address, port and
  transport are refused when they are validated, instead of failing at start.
- `honeypot run PLUGIN --listen` sets the address of the plugin's first protocol
  only when the plugin has two protocols on the same transport, such as SMB.
- The console shows the domain of a login when there is one.
- smbprotocol is a development dependency, for the SMB integration tests.
- NTLM and SPNEGO moved out of the SMB honeypot into a module shared with the RDP
  honeypot, and the settings both use to describe the Windows host into another.
- The SMB honeypot asks a client whose first login token is for Kerberos, but which
  also offers NTLM, to use NTLM, where it used to refuse the login.
- paho-mqtt and aiocoap are development dependencies, for the MQTT and CoAP
  integration tests.
- boto3 and the Python clients of Docker and Kubernetes are development dependencies, for
  the integration tests of the cloud honeypots.
- The HTTP request loop can stream answers and hand a connection over to another protocol.

## [0.1.0]

First development release: the platform core and the HTTP honeypot.

### Added

- Plugin contract (`HoneypotPlugin`, `PluginMetadata`, `PluginContext`) and a
  registry. The registry discovers built-in plugins and those installed through the
  `honeypot.plugins` entry point group. It also validates metadata and settings and
  orders plugins by dependency.
- Configuration manager: strict YAML loading with duplicate-key detection, validated
  immutable models, and paths resolved relative to the configuration file.
- Event schema version 1.0 with 13 event types and validated payloads.
- Event pipeline: bounded non-blocking queue, de-duplication, enrichment, batching
  and retries with backoff. Delivers to console, JSON Lines and SQLite sinks.
- Session manager: every event is attached to a session with full network context.
- TCP and UDP connection management:
  - global and per-source connection limits,
  - per-source rate limiting,
  - idle and session timeouts,
  - per-session byte limits,
  - UDP amplification guard,
  - TLS.
- Engine: lifecycle management with failure isolation, periodic health checks and an
  atomically written status file.
- HTTP honeypot with the `nginx-default` and `wordpress` application profiles:
  - credential capture from forms, HTTP Basic authentication and XML-RPC,
  - upload recording,
  - web attack, reconnaissance, proxy probe and scanner detection.
- Command-line interface: `run`, `config validate`, `plugins list|show`,
  `sessions list|show`, `events list` and `health`.
- Container image and compose file for a hardened single-sensor deployment.
- Unit, integration, security and end-to-end test suites, and continuous
  integration on Python 3.11, 3.12 and 3.13.
