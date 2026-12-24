# Security policy

A honeypot is software that invites attack. Its own security is therefore the first
requirement, not a feature. This document describes the security model, the
guarantees the code makes, what the operator is responsible for, and how to report a
vulnerability.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it privately via
the repository's private vulnerability reporting ("Report a vulnerability" on the
Security tab), with:

- the affected version or commit,
- a description of the problem and its impact,
- steps or a proof of concept to reproduce it.

You will receive an acknowledgement, and we will keep you informed while a fix is
prepared. Please give us reasonable time to release the fix before disclosing it.

## Supported versions

Until a stable release exists, only the latest commit on the default branch receives
security fixes.

## Threat model

**Assets:** the host and network the honeypot runs on, the data it has captured, and
the integrity of that data.

**Adversaries:** anyone who can reach a decoy service. They control every byte the
services receive and may send malformed, oversized or deliberately slow input. They
may try to fingerprint the honeypot, exhaust its resources, use it to attack third
parties, inject content into logs and terminals viewed by analysts, or break out of
the decoy into the host.

**Out of scope for the current version:** adversaries with local access to the host,
and a compromised operator account.

## Guarantees made by the code

These properties are enforced in code and covered by automated tests.

- **Nothing is executed.** No input is passed to a shell, interpreter, template engine,
  deserializer or `eval`. XML is parsed only after documents that declare a DOCTYPE or
  entities are rejected. The simulated shell of SSH, Telnet, FTP, the device web interface,
  Docker and Kubernetes is a parser and a set of Python functions working on an in-memory
  filesystem: it never starts a process or touches a real file, and arithmetic, globbing and
  text tools are written so that no input makes them slow. The database honeypots keep their
  data in memory: `COPY ... PROGRAM`, user-defined functions, Redis modules and Lua scripts,
  MongoDB and Elasticsearch scripts are recorded and never run, and their file functions
  work on files that exist only in memory. A mail message is parsed by the standard library
  and summarised; its attachments are hashed and never opened, unless malware collection is
  on, which examines them as described below. The POP3 and IMAP decoy mailboxes are built
  from the configuration, never from client input, and `APPEND` is refused. The SMB honeypot
  refuses every RPC interface but the server service, which only lists the configured
  shares, so the service control manager, task scheduler and registry are never reached. The
  RDP honeypot refuses every login, so no desktop, drive or other channel is ever opened,
  and the VNC desktop is a single colour on which keystrokes and clipboard text are only
  recorded. MQTT messages and CoAP requests are recorded and control nothing: a changed CoAP
  resource is a value in memory. The Modbus, S7comm and BACnet honeypots control no
  equipment: their process is computed, and program blocks loaded over S7comm are never
  interpreted. The Docker and Kubernetes honeypots use no container engine: a container is
  an in-memory filesystem and the simulated shell, and the host that an escaped container
  reaches is simulated as well.
- **No real credentials.** The keys, tokens and passwords that the cloud honeypots hand out
  are random, made for each source address and valid nowhere else. The cloud metadata
  honeypot never asks the metadata service of the machine it runs on.
- **No outbound activity.** Request contents never cause name resolution or outbound
  connections. URLs, hosts and JNDI expressions in requests are only recorded. `wget`,
  `curl` and the other network commands of the simulated shell only pretend. FTP active mode
  and SSH port forwarding are refused, the SMTP honeypot never delivers, relays or bounces a
  message (even as an open relay), the DNS honeypot never forwards a query, Redis
  replication and `MIGRATE` connect to nothing, and SMB paths that name other hosts are
  served from the local decoy shares. An RDP routing token that names another server is only
  recorded. The MQTT honeypot never delivers a message to any connection but the one that
  sent it, so it cannot relay commands between bots, and the CoAP honeypot refuses to act as
  a proxy. UPnP port mappings forward nothing, and event callbacks are never contacted. The
  industrial honeypots do not act as a gateway or router to other devices, and the BACnet
  honeypot sends no broadcasts and refuses to manage them. Commands injected into the device
  web interface run in the simulated shell, and changed DNS servers are only shown. The
  Docker honeypot pulls no images and fetches no build contexts, and the Kubernetes honeypot
  calls no webhooks. Plugins must declare outbound network needs in their metadata, and none
  of the built-in plugins does. The engine and the honeypots do not use the code
  that talks to threat intelligence services.
- **Threat intelligence is asked only by you.** Only `honeypot intelligence update` and
  `lookup`, and `honeypot investigations show --enrich`, connect to services, and only to
  those that the configuration lists. No type of indicator is sent to a service unless you
  allow it for that service. Private addresses and host names, URLs with credentials, canary
  tokens from the configuration, addresses of the sensor and what you list under `withhold`
  are never sent. Files, commands, passwords and events are not sent at all, and nothing is
  reported or published. Connections use verified HTTPS and follow no redirects. Keys are
  read from the environment or a file, and never appear in output. See [threat
  intelligence](docs/threat-intelligence.md).
- **Uploads are not stored unless you ask for it.** Malware collection is off by default.
  Without it, an uploaded file is recorded as its SHA-256 hash, size and name, an HTTP
  request keeps a bounded preview of its body, and an email message keeps its headers, a
  bounded text preview, its links and a hash of each attachment. File content is not written
  to disk. Files sent over SSH or FTP are kept in the session's in-memory filesystem, within
  a per-session quota, and discarded when the connection ends. Files sent over SMB are kept
  in the connection's copy of the shares in the same way. Files that commands injected into
  the device web interface write are kept in memory for each source address, within a quota.
  Program blocks loaded over S7comm are hashed as they arrive and not kept. Objects uploaded
  to the S3 honeypot and files copied into containers are kept in memory for each source
  address, within a quota.
- **Collected malware cannot run.** With malware collection on, files are stored under their
  hash, encoded, with mode `0600` in a directory with mode `0700`, and never under a name an
  attacker chose. Number, size and total size are limited, also for each source address, and
  nothing is stored when the disk is nearly full. The analysis only reads a file. It runs in
  a process of its own for each file, which gives up the right to open files and sockets, to
  start processes and to write to disk before it looks at the content, and has limits on
  memory and time. Its report is validated like input from outside. Archives are opened in
  memory with limits on depth, number and size. The sensor sends samples, hashes and reports
  to nobody, and only hashes can be looked up, if you ask for it. `honeypot samples export`
  is the only way to get the original file back, and it never makes it executable.
- **Bounded resources.** Each listener enforces limits on:
  - total connections,
  - connections per source,
  - connection rate per source,
  - idle time,
  - session length,
  - bytes per session.

  HTTP enforces header, body and request-count limits. The shell bounds line length,
  output, commands per line and nesting. The database honeypots bound message and
  argument sizes, nesting depth, the rows a query may examine and `SLEEP()`; each
  source address may add only `storage_quota_bytes` of data, and only
  `max_tracked_sources` sources are remembered. The set of tracked sources is
  bounded and fails closed when full. The SMB honeypot bounds message size,
  compounded requests and RPC requests, and each connection may add only
  `max_upload_bytes` and `max_files` to its shares. The RDP and VNC honeypots check
  every length before reading and bound each message. The MQTT honeypot bounds
  packet size, subscriptions and the retained messages each connection adds. The
  CoAP honeypot bounds uploads and the values each source address changes, for at most
  `max_tracked_sources` addresses, and the UPnP honeypot the port mappings in the same
  way. The device web interface honeypot bounds the logins, users, settings and files of
  each address, for at most `max_tracked_sources` addresses. The industrial honeypots
  bound message and block sizes, and a source address can change only the fixed memory or
  objects of the device, for at most `max_tracked_sources` addresses. The S3, Docker and
  Kubernetes honeypots bound the objects, containers and files that each address may keep,
  for at most `max_tracked_sources` addresses, and the number of canary tokens remembered
  is bounded too. The event queue is bounded: when it is full,
  events are dropped and counted, and the services keep working.
- **No reflection amplification.** UDP replies are capped at a configurable multiple
  of the request size. The DNS honeypot sends a truncated reply, or none, when a full
  one would exceed the cap, and drops DNS responses sent to it. The CoAP honeypot
  splits long replies into blocks that fit the cap, sends no notifications, and drops
  responses sent to it. The UPnP honeypot leaves out SSDP responses that exceed the cap,
  and the BACnet honeypot answers with a short abort instead.
- **Linear-time detection.** Every detection pattern is tested against long
  adversarial inputs to rule out catastrophic backtracking (ReDoS).
- **Safe output.** Attacker-controlled text is escaped before it reaches a terminal
  or a text log line: control characters, Unicode line separators and bidirectional
  overrides. JSON output is ASCII-only, one record per line.
- **Strict configuration.** Unknown keys, duplicate YAML keys and invalid values are
  rejected before anything starts, and so are two listeners on the same address,
  port and transport. Profile files cannot reference paths outside their directory.
- **Failure isolation.** An exception in a connection handler ends only that session.
  A plugin that fails to start does not stop the others.
- **Restricted plugin access.** A plugin receives a context object that can create
  listeners and sessions and issue canary tokens. It has no direct access to the event pipeline, storage or
  other plugins.
- **Least privilege at rest.** Event files and databases are created with mode
  `0640` and their directories with `0750`. The SQLite reader used by the command
  line opens databases read-only.

## Operator responsibilities

The code cannot enforce everything. When deploying:

1. **Run without privileges.** Use an unprivileged user and a port above 1024.
   Publish the low port with the container runtime or a firewall redirect. The
   provided container image runs as UID 10001 with every capability dropped.
2. **Deny outbound traffic** from the honeypot, at the host or network firewall.
   None of the built-in plugins needs it. See [deployment](docs/deployment.md).
3. **Isolate the honeypot** from production networks, ideally on a dedicated host,
   VM or VLAN with no route to internal systems.
4. **Keep management private.** Do not expose the status file, event files or
   database through the decoy interfaces or to the internet.
5. **Protect captured data.** Captured credentials are real secrets that belong to
   someone, and the NTLM hashes the SMB and RDP honeypots record, and the VNC
   answers, can be cracked to recover them. Restrict access, define a retention period and comply with applicable law.
6. **Use real certificates carefully.** Never reuse a production private key for a
   decoy TLS listener, database certificate or SSH host key.
7. **Keep SSH host keys private.** Store `host_key_directory` outside anything a decoy
   service can reach, and keep the real SSH server on another port restricted to
   trusted addresses.
8. **Handle collected malware with care.** If you turn on malware collection, keep the
   quarantine off shares and out of ordinary backups, define a retention period, and export
   samples only on a machine made for examining them. Files may contain personal data stolen
   elsewhere. Run the sensor as an unprivileged user: one of the limits on the analysis does
   not apply to root. See [malware collection](docs/malware-collection.md#safety).
9. **Decide what to share.** Every lookup tells a service what you saw. Use threat
   intelligence on another machine than the sensor, so that the sensor needs no outbound
   connections, list your own public addresses and domains under `withhold`, and read an
   exported investigation before you pass it on.
10. **Plant only made-up values.** Canary tokens, decoy buckets, secrets and startup scripts
    are shown to attackers. Never put a real credential into them, never mount a real
    Docker socket into the honeypot's container, and do not redirect the metadata address of
    a real cloud instance to the honeypot.

## Known limitations

- The analysis process is limited by resource limits, not by a separate user, namespace or
  system call filter: it could still read what it has open and use processor time until it
  is stopped. The deployment guide adds those barriers around the whole sensor.
- Collected files are analysed but not run, so what a program does is not observed.
- Investigations and their scores order what was recorded. They are made by rules that can
  be wrong in both directions, and prove neither who attacked nor that an attack would have
  succeeded.
- Interaction level 4 (isolated real environment) is not implemented yet. Plugins
  that execute untrusted code are only accepted at level 4.
- There is no management API yet, so authentication, role-based access control and
  audit logging of operator actions are not implemented. They are on the roadmap.
- A determined adversary can fingerprint any emulated service. Profiles reduce
  obvious differences but cannot remove all of them.
- The SMB honeypot speaks neither SMB1 nor SMB 3, never signs, and makes every
  accepted login a guest session. Recent Windows clients therefore refuse to open its
  shares, although their logins are still recorded.
- The RDP honeypot never completes a login and disconnects clients without Network
  Level Authentication after their settings, so no client sees a desktop. The VNC
  desktop never changes.
