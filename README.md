# Honeypot

Honeypot is a modular, multi-protocol honeypot and deception platform written in
Python. It runs decoy network services, records everything attackers do against them
as structured events, and classifies what it sees.

Every protocol is a plugin. All plugins share one engine for connection handling, rate
limiting, sessions, health reporting and event delivery. Adding a service therefore
means writing protocol behaviour, not infrastructure.

> **Status: early development.** The platform core and honeypots for HTTP/HTTPS,
> SSH, Telnet, FTP, SMTP, POP3, IMAP, SMB, RDP, VNC, MQTT, CoAP, UPnP, DNS,
> device web interfaces, Modbus, S7comm, BACnet, cloud metadata, S3, Docker, Kubernetes,
> MySQL, PostgreSQL, Redis, MongoDB and Elasticsearch are implemented and tested, and so
> are the collection and static analysis of the files attackers send, and the analysis of
> what was recorded.
> Further protocols, a dashboard and distributed deployment are planned;
> see the [roadmap](docs/roadmap.md). Only features described as implemented below
> exist.

## What works today

- **Plugin engine.** Plugins are discovered (built-in and installed packages), their
  metadata and settings are validated, and they start in dependency order. A failing
  plugin is isolated and does not stop the others.
- **Connection management.** asyncio TCP and UDP listeners. They enforce limits on
  total and per-source connections, per-source connection rate, idle time, session
  length and session size. UDP replies are limited in size so the service cannot be
  used for amplification. TLS is supported on TCP.
- **Sessions.** Every interaction belongs to a session with a stable id, and every
  event carries the session's context.
- **Event pipeline.** A versioned, validated event schema with 19 event types. Events
  go through a non-blocking bounded queue with de-duplication, enrichment, batching
  and retries. They are delivered to console, JSON Lines and SQLite sinks.
- **HTTP honeypot** (interaction levels 1 and 2):
  - Serves data-driven application profiles. Built in are `nginx-default`,
    `wordpress`, `phpmyadmin`, `router` and `api-gateway`.
  - Captures login attempts from forms, JSON APIs, HTTP Basic authentication and
    WordPress XML-RPC (including `system.multicall`).
  - Records uploaded files by hash.
  - Classifies web attacks with over 40 detection rules: SQL injection, XSS,
    traversal, file inclusion, SSRF, command injection, template and expression
    injection, XXE, deserialization, Log4Shell and authentication bypass tricks.
  - Recognises reconnaissance, proxy probes and common scanning tools.
- **SSH honeypot** (levels 2 and 3): looks like OpenSSH on Ubuntu, records client
  software, passwords, public keys and port forwarding requests, and gives allowed
  logins a simulated shell. Files sent with `scp` or SFTP, or piped into a command, are
  hashed and kept for the session.
- **Telnet honeypot** (levels 2 and 3): a Linux login prompt with the same
  simulated shell.
- **FTP honeypot** (levels 2 and 3): looks like vsftpd, with passive transfers,
  upload recording and FTP bounce detection. Active mode is refused.
- **SMTP honeypot** (level 2): looks like Postfix, with `STARTTLS` and `AUTH`. It
  records logins, commands and every message (headers, text preview, links and
  attachment hashes), and recognises open relay tests, mailbox harvesting and
  attacks on Exim and on `STARTTLS`. It never delivers or forwards anything.
- **POP3 and IMAP honeypots** (level 2): look like Dovecot. They record logins
  (`USER`/`PASS`, `AUTH` and `LOGIN`) and commands, and give the logins you allow a
  mailbox of decoy messages that clients can list, search, read and flag. Each message
  read is recorded. Changes last for the connection only.
- **SMB honeypot** (level 2): a Windows file server speaking SMB 2.0.2 and 2.1. It
  records NTLM logins as hashes in hashcat's format and gives the logins you allow
  decoy shares to browse, read and upload to. It records file transfers, named pipes
  and RPC interfaces, and recognises share enumeration and binds to the service
  control manager, the task scheduler and the user and registry interfaces. Changes
  last for the connection only.
- **RDP honeypot** (level 2): looks like Windows Server 2019. It records the username
  a client connects with and, for clients using Network Level Authentication, the
  NTLM answer as a hash in hashcat's format. Other clients are read up to the
  settings they send, and BlueKeep scans are recognised. No login succeeds.
- **VNC honeypot** (level 2): records every password as a hash in John the Ripper's
  format and recognises attempts to skip authentication. The passwords you allow
  open an empty desktop, on which keystrokes and clipboard text are recorded.
- **MQTT honeypot** (level 2): a broker that looks like Mosquitto, with retained
  messages from smart home devices. It records logins, subscriptions and messages,
  and recognises topic enumeration, device takeover, firmware updates and download
  commands. It never passes a message from one client to another.
- **CoAP honeypot** (level 2): an IoT device whose sensors, lock, configuration and
  firmware anyone can read or change over UDP. It records requests and uploads, and
  recognises discovery, device control, firmware updates and proxy requests. Long
  replies are split into blocks, so it is of little use for reflection attacks.
- **UPnP honeypot** (level 2): a home router found over SSDP, whose port mappings
  anyone can read and change over SOAP. It records every call, and recognises
  mappings that would make it a proxy, command injection and callback abuse. It
  forwards nothing.
- **Device web interface honeypot** (levels 2 and 3): a router, an IP camera or a NAS
  with default passwords. Each attacker can change settings, passwords and DNS servers
  for themselves. It recognises exploits of 13 well-known device flaws and a login
  bypass, and runs injected commands in the simulated shell of an embedded system.
- **Industrial honeypots** (level 2), which run a simulated process that reacts to what
  attackers change: stop a pump and its flow stops. Each attacker sees only their own
  changes, and device profiles in YAML describe the device and its process.
  - **Modbus**: a controller over Modbus/TCP. It recognises writes, attempts to silence
    or program the controller, and scans.
  - **S7comm**: a SIMATIC S7-300 with system status lists, program blocks and an optional
    password. It records loaded blocks by hash and passwords in clear text, and
    recognises writes, stops and changes to the program.
  - **BACnet**: a building controller over UDP, with replies bounded against
    amplification. It recognises searches, writes, restarts and attempts to silence the
    device.
- **Cloud honeypots**, which hand out made-up credentials and recognise them when they
  are used:
  - **Cloud metadata** (level 2): the metadata service of an AWS, Google Cloud or Azure
    instance. It recognises requests for credentials and startup scripts.
  - **S3** (level 2): decoy buckets, some public. It checks signatures, accepts the
    access keys that the other cloud honeypots hand out, and recognises enumeration,
    deletion, ransom notes and encryption with the attacker's key.
  - **Docker** (level 3): an engine that is open to anyone. Commands in containers run in
    the simulated shell, and a container that breaks out reaches a simulated host. It
    recognises escapes, miners and changes to the containers that were there before.
  - **Kubernetes** (level 3): an API server and a kubelet that work with `kubectl`. It
    recognises new workloads, stolen secrets and tokens, changed roles and webhooks, and
    the same escapes.
- **Canary tokens**: made-up values that you plant, or that the cloud honeypots issue. When
  one appears in what a client sends to any honeypot, the event names the token and the
  address it was given to.
- **DNS honeypot** (level 2): an authoritative-only server over UDP and TCP that
  records queries and recognises zone transfers, fingerprinting and open resolver
  probes. It never recurses, and its UDP replies are bounded against amplification.
- **Database honeypots** (level 2), each speaking its own wire protocol well enough
  for the real clients and attack tools:
  - **MySQL** (5.7) and **PostgreSQL** (13) share an SQL engine over decoy tables.
    They answer the `information_schema`, `mysql` and `pg_catalog` queries that
    clients and tools send, support TLS and prepared statements, and work with the
    `psql` describe commands.
  - **Redis** (5.0) keeps strings, lists, hashes and sets.
  - **MongoDB** (6.0) answers `OP_MSG` and legacy queries, with the query, update
    and aggregation operators most tools use.
  - **Elasticsearch** (7.17) serves the REST API for indices, documents, search and
    the cluster.

  They record logins, every statement or command, administrative operations,
  configuration changes and enumeration. They recognise the usual attacks: file
  reads and writes through the database, command execution, rogue replication,
  module and UDF loading, server-side scripts and ransom notes. Each source address
  gets its own copy of the decoy data, so what one attacker deletes the others still
  see.
- **Simulated Linux system** shared by SSH, Telnet, FTP, the device web interface, Docker
  and Kubernetes: an Ubuntu server, a BusyBox device or a container, with an in-memory
  filesystem and a shell with over 100 commands written in Python. Every command line is
  recorded and tagged by intent, such as download, persistence or evasion.
- **Malware collection**, off by default. Files that attackers upload, write with commands
  or attach to mail are kept in a quarantine, encoded so that they cannot be run. Each is
  analysed without running it, in a locked-down process of its own: file type, ELF and PE
  details, what archives contain, addresses and wallets, and 47 YARA rules plus your own.
  The report gives a verdict with the evidence for it, and shows which samples are related.
- **Investigations.** Recorded sessions of every protocol that belong together are put into
  one investigation, with the reasons and how sure they are. It names over 20 behaviours,
  from password guessing to the use of stolen credentials, maps them to MITRE ATT&CK, and
  has a score whose every point is explained by recorded events.
- **Threat intelligence**, off by default. Commands can compare an investigation with feeds
  from AlienVault OTX, MISP and TAXII servers, and ask VirusTotal, AbuseIPDB and GreyNoise
  about what you allow to be shared. Answers are cached and limits of the services kept.
  Investigations can be exported as STIX 2.1. A running sensor contacts no service.
- **Command-line interface** to run honeypots, validate configuration, inspect
  plugins, browse recorded sessions, events, samples and investigations, and check health.
- **Container image** that runs as a non-root user on a read-only filesystem.

Nothing an attacker sends is executed, fetched or resolved by a honeypot. Unless you turn on
malware collection, no file they send is stored either: uploads are recorded as a hash and a
short preview, and files sent over SSH, FTP or SMB are kept in memory until the connection
ends. The database and cloud honeypots keep their data in memory: scripts, programs,
libraries and container images they are asked to run are recorded and never run.

## Quick start

Requirements: Linux or macOS, Python 3.11 or newer, and [uv](https://docs.astral.sh/uv/).

```console
$ git clone <repository-url> honeypot && cd honeypot
$ uv sync
$ uv run honeypot run http
```

This serves the default nginx page on `127.0.0.1:8080`. Each request appears on the
console and is stored in `var/events.jsonl` and `var/honeypot.db`. In another
terminal:

```console
$ curl -s 'http://127.0.0.1:8080/?id=1%27%20OR%20%271%27=%271' > /dev/null
$ uv run honeypot events list --limit 5
$ uv run honeypot sessions list
$ uv run honeypot investigations list
```

To serve a WordPress site instead, or to run several honeypots, use a configuration
file:

```console
$ cp configs/honeypot.example.yaml configs/honeypot.yaml
$ uv run honeypot config validate configs/honeypot.yaml
$ uv run honeypot run --config configs/honeypot.yaml
```

To keep and examine the files attackers send, read about [malware
collection](docs/malware-collection.md) and add `--collect`:

```console
$ uv run honeypot run ssh --collect
$ uv run honeypot samples list
```

To run it as a hardened container:

```console
$ docker compose -f deployment/compose.yaml up -d --build
```

Read the [deployment guide](docs/deployment.md) before exposing a honeypot to an
untrusted network.

## Command-line reference

| Command | Purpose |
|---|---|
| `honeypot run [NAME...] [--config FILE] [--listen HOST:PORT] [--collect]` | Run honeypots in the foreground until SIGINT or SIGTERM |
| `honeypot config validate FILE` | Validate a configuration, including plugin settings and profiles |
| `honeypot plugins list` | List installed plugins |
| `honeypot plugins show PLUGIN` | Show a plugin's metadata and settings schema |
| `honeypot sessions list [--honeypot NAME] [--source-ip IP]` | List recorded sessions |
| `honeypot sessions show SESSION_ID` | Show the timeline of one session (an id prefix is enough) |
| `honeypot events list [--type TYPE] [--source-ip IP] [--json]` | List recorded events |
| `honeypot investigations list [--since PERIOD] [--min-score N] [--json]` | Group sessions of the last 24 hours, or another period, into scored investigations |
| `honeypot investigations show ID [--enrich]` | Explain an investigation, and with `--enrich` ask threat intelligence services about it |
| `honeypot investigations export ID FILE [--tlp LEVEL]` | Write an investigation as a STIX 2.1 bundle |
| `honeypot intelligence status --config FILE` | List the configured threat intelligence services and their use |
| `honeypot intelligence update --config FILE [FEED...]` | Download new indicators from the feeds |
| `honeypot intelligence lookup --config FILE INDICATOR` | Ask about an address, domain, URL or SHA-256 hash |
| `honeypot samples list [--verdict VERDICT] [--type TYPE] [--json]` | List collected files |
| `honeypot samples show SHA256` | Show the analysis of a file, where it came from and related ones (a hash prefix is enough) |
| `honeypot samples export SHA256 FILE` | Write the original content of a sample to a file |
| `honeypot samples delete SHA256...` | Delete samples |
| `honeypot samples rescan` | Analyse samples again after the rules changed |
| `honeypot samples analyze FILE...` | Analyse any files without collecting them |
| `honeypot health --status-file FILE` | Exit 0 if the engine is running and healthy |

The `sessions`, `events` and `investigations` commands read the SQLite database given by
`--database`, or by the SQLite sink of `--config`, and open it read-only. Exit codes: `0`
success, `1` runtime failure, `2` invalid usage or configuration.

## Documentation

| Document | Contents |
|---|---|
| [Installation](docs/installation.md) | Installing from source, as a package or as a container |
| [Configuration](docs/configuration.md) | Every configuration key and its default |
| [Deployment](docs/deployment.md) | Running safely on a network: isolation, egress, hardening |
| [HTTP honeypot](docs/protocols/http.md) | Profiles, credential capture and detection rules |
| [SSH honeypot](docs/protocols/ssh.md) | Authentication capture, sessions and host keys |
| [Telnet honeypot](docs/protocols/telnet.md) | Login capture and terminal handling |
| [FTP honeypot](docs/protocols/ftp.md) | Logins, transfers and attack detection |
| [SMTP honeypot](docs/protocols/smtp.md) | Logins, messages, relay tests and attack detection |
| [POP3 honeypot](docs/protocols/pop3.md) | Logins, decoy mailboxes and `STLS` |
| [IMAP honeypot](docs/protocols/imap.md) | Logins, mailboxes, search and fetch |
| [SMB honeypot](docs/protocols/smb.md) | NTLM logins, shares, file transfers and RPC |
| [RDP honeypot](docs/protocols/rdp.md) | Connection requests, NLA logins and BlueKeep scans |
| [VNC honeypot](docs/protocols/vnc.md) | Passwords, keystrokes and clipboard text |
| [MQTT honeypot](docs/protocols/mqtt.md) | Logins, decoy devices, messages and device takeover |
| [CoAP honeypot](docs/protocols/coap.md) | Decoy resources, uploads and the amplification guard |
| [UPnP honeypot](docs/protocols/upnp.md) | SSDP discovery, port mappings and router exploits |
| [Device web interface honeypot](docs/protocols/device-web.md) | Router, camera and NAS pages, device exploits and injected commands |
| [Modbus honeypot](docs/protocols/modbus.md) | Functions, writes and scans |
| [S7comm honeypot](docs/protocols/s7comm.md) | Variables, status lists, program blocks and passwords |
| [BACnet honeypot](docs/protocols/bacnet.md) | Objects, priorities, device control and the amplification guard |
| [Device profiles](docs/device-profiles.md) | The industrial devices and processes, and how to write your own |
| [Cloud metadata honeypot](docs/protocols/cloud-metadata.md) | AWS, Google Cloud and Azure metadata, and the credentials in it |
| [S3 honeypot](docs/protocols/s3.md) | Decoy buckets, access keys and ransom detection |
| [Docker honeypot](docs/protocols/docker.md) | Containers, builds, escapes and the container rules |
| [Kubernetes honeypot](docs/protocols/kubernetes.md) | The API server, the kubelet, pods and access |
| [Canary tokens](docs/canary-tokens.md) | Planting made-up values and recognising stolen ones |
| [Malware collection](docs/malware-collection.md) | The quarantine, static analysis, YARA rules and working with samples |
| [Investigations](docs/investigations.md) | Which sessions belong together, behaviours, scores and ATT&CK techniques |
| [Threat intelligence](docs/threat-intelligence.md) | Services and feeds, what is sent to them, and STIX export |
| [DNS honeypot](docs/protocols/dns.md) | Zones, answers and the amplification guard |
| [MySQL honeypot](docs/protocols/mysql.md) | Logins, SQL, file access and attack detection |
| [PostgreSQL honeypot](docs/protocols/postgresql.md) | Logins, SQL, `COPY ... PROGRAM` and attack detection |
| [Redis honeypot](docs/protocols/redis.md) | Commands, replication and module attacks |
| [MongoDB honeypot](docs/protocols/mongodb.md) | Commands, SCRAM logins and ransom detection |
| [Elasticsearch honeypot](docs/protocols/elasticsearch.md) | REST API, scripts and snapshot attacks |
| [Simulated system](docs/simulated-system.md) | The filesystem, shell and system profiles behind SSH, Telnet, FTP, the device web interface and containers |
| [Events](docs/events.md) | The event schema and storage format |
| [Plugin development](docs/plugins.md) | Writing a new honeypot plugin |
| [Architecture](docs/architecture.md) | Design, components and architectural decisions |
| [Roadmap](docs/roadmap.md) | Phases and the implementation checklist |
| [Development](docs/development.md) | Setting up a development environment |
| [Testing](docs/testing.md) | Test strategy and how to run the suites |
| [Troubleshooting](docs/troubleshooting.md) | Common problems and their causes |
| [Competitive analysis](docs/competitive-analysis.md) | How this project relates to existing honeypots |
| [Security policy](SECURITY.md) | Security model and how to report vulnerabilities |
| [Contributing](CONTRIBUTING.md) | How to contribute |
| [Changelog](CHANGELOG.md) | Release history |

## Legal and ethical use

Run honeypots only on networks and systems you are authorised to operate. Depending
on your jurisdiction, recording network traffic and credentials may be subject to
privacy, data protection or interception law. Treat captured data as sensitive.
