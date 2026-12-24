# Architecture

This document describes how Honeypot is built today and why, and where the design is
heading. Status markers distinguish what exists from what is planned. See the
[roadmap](roadmap.md) for the full checklist.

## Goals

1. **One engine, many protocols.** Connection handling, limits, sessions, telemetry
   and health are written once. A protocol plugin contains only protocol behaviour.
2. **Safe by construction.** The platform never executes or fetches what attackers send. It
   writes files of attackers to disk only if asked to, in a form that cannot run. Every
   resource an attacker can consume is bounded.
3. **Uniform, trustworthy data.** Every observation becomes a validated, versioned
   event with the same envelope, whichever protocol produced it. Cross-protocol
   analysis is only possible on top of this.
4. **Runnable at every stage.** The platform ships in small increments, each fully
   tested and documented.

## Architectural style

Honeypot is a **modular monolith**. A single Python process (the *sensor*) hosts the
engine and any number of honeypot plugin instances. Modules have explicit boundaries
and narrow interfaces, so parts can later move into separate processes without
redesign:

- plugins run in their own worker processes or containers for isolation,
- sensors forward events to a central collector for distributed deployments.

This is a deliberate choice against starting with microservices. Most deployments
are a single host, and a distributed design from the start would add operational
complexity, failure modes and debugging cost before there is a need for them.

## Component overview

```
                     +----------------------------------------------+
  configuration ---> |  Config manager (config/)                    |
  (YAML)             |  strict loading, validated immutable models  |
                     +----------------------+-----------------------+
                                            |
                     +----------------------v-----------------------+
                     |  Engine (core/)                              |
                     |  plan -> start plugins -> health loop -> stop|
                     +---+-------------------+----------------------+
                         |                   |
          +--------------v------+   +--------v-----------------------------+
          | Plugin registry     |   | Plugin instances (deception/)        |
          | (plugins/)          |   |  HTTP, SSH, Telnet, FTP, SMTP, POP3, |
          | discovery,          |   |  IMAP, SMB, RDP, VNC, DNS, MySQL,    |
          | validation, order   |   |  PostgreSQL, Redis, MongoDB,         |
          +---------------------+   |  Elasticsearch, MQTT, CoAP, UPnP,    |
                                    |  device web interfaces, Modbus,      |
                                    |  S7comm, BACnet, cloud metadata, S3, |
                                    |  Docker, Kubernetes                  |
                                    |  built on NetworkHoneypot            |
                                    +--------+-----------------------------+
                                             | PluginContext (restricted)
                                             v
                     +----------------------------------------------+
  attacker  <------> |  Connection manager (network/)               |
  traffic            |  TCP/UDP listeners, TLS, admission control,  |
                     |  timeouts, byte limits, amplification guard  |
                     +----------------------+-----------------------+
                                            |
                     +----------------------v-----------------------+
                     |  Session manager (sessions/)                 |
                     |  session ids, envelope fields, lifecycle,    |
                     |  canary tokens                               |
                     +----------------------+--------------+--------+
                                            |              | content of files
                                            |              v (if enabled)
                                            |     +--------+---------------+
                                            |     | Collector (collection/)|
                                            |     | quarantine, index      |
                                            |     +---+----------------+---+
                                            |         |                ^
                                            |  sample |                | report
                                            |         v                |
                                            |     +---+----------------+---+
                                            |     | Analysis process, one  |
                                            |     | for each sample        |
                                            |     | (malware_analysis/)    |
                                            |     +------------------------+
                                            | Event (validated)
                     +----------------------v-----------------------+
                     |  Event pipeline (telemetry/)                 |
                     |  bounded queue -> dedup -> enrich -> batch   |
                     |  -> retrying delivery to every sink          |
                     +-----+----------------+---------------+-------+
                           |                |               |
                        console          JSON Lines       SQLite (storage/)
                                                            |
                                                  CLI: sessions, events
                                                            |
                                              CLI: investigations (analysis/)
                                                            |
                                              CLI: intelligence, --enrich
                                                (threat_intelligence/)
                                                            |
                                                 services, only if listed
```

The commands at the bottom right are programs of their own that read what was stored. They
are not part of a running sensor.

## Modules

| Package | Responsibility |
|---|---|
| `honeypot.common` | Exceptions, text escaping and truncation, time helpers |
| `honeypot.config` | Configuration models and the YAML loader |
| `honeypot.telemetry` | Event schema, enrichment, pipeline and sinks |
| `honeypot.storage` | SQLite schema, migrations, writer and read-only reader |
| `honeypot.sessions` | Session lifecycle, event emission and the registry of canary tokens |
| `honeypot.collection` | The collector that takes files from sessions, the quarantine, the index of samples and the `samples` commands |
| `honeypot.malware_analysis` | File types, ELF and PE details, archives, indicators, YARA rules and verdicts, the process that analyses a sample and the code that starts it |
| `honeypot.analysis` | Summaries of sessions, the links between them, behaviours, the ATT&CK mapping, scores and the `investigations` commands |
| `honeypot.threat_intelligence` | What may be shared, the HTTPS client, lookups and feeds, the database of answers and indicators, STIX export and the `intelligence` commands |
| `honeypot.network` | TCP and UDP listeners, admission control, TLS, framed reading and TLS started mid-connection, and the bridge that runs asyncio protocol libraries over a listener's connections |
| `honeypot.plugins` | Plugin contract, `NetworkHoneypot` base class, registry |
| `honeypot.core` | Engine, health reporting, logging setup |
| `honeypot.deception.web` | Web attack detection, form parsing, the HTTP request loop and the HTTP honeypot |
| `honeypot.deception.system` | System profiles and the in-memory filesystem |
| `honeypot.deception.shell` | Shell parser, interpreter and commands of the simulated system |
| `honeypot.deception.auth` | Credential rules and login recording, shared by every honeypot that accepts logins |
| `honeypot.deception.remote` | SSH, Telnet, FTP, RDP and VNC honeypots |
| `honeypot.deception.mail` | The SMTP, POP3 and IMAP honeypots, the decoy mailboxes and the message summaries mail honeypots record |
| `honeypot.deception.files` | The SMB honeypot: SMB2, DCE/RPC for the server service, and the per-connection share trees |
| `honeypot.deception.ntlm` | NTLM and SPNEGO messages as a server sees them, shared by the SMB and RDP honeypots |
| `honeypot.deception.windows` | The names, version and clock of the imitated Windows host, shared by the SMB and RDP honeypots |
| `honeypot.deception.iot` | The MQTT, CoAP and UPnP honeypots, each with its codec, detection rules and server, the payload handling they share, and the device web interface honeypot |
| `honeypot.deception.ics` | The Modbus, S7comm and BACnet honeypots, each with its codec and device, and the device profiles and simulated process they share |
| `honeypot.deception.cloud` | The cloud metadata, S3, Docker and Kubernetes honeypots, the made-up credentials and the containers they share |
| `honeypot.deception.infrastructure` | The DNS honeypot: message codec, zones and server |
| `honeypot.deception.database` | The database honeypots: per-source state and quotas, an SQL lexer, parser and engine shared by MySQL and PostgreSQL, each protocol's codec and commands, SCRAM and generated TLS certificates |
| `honeypot.cli` | Command-line interface |

Dependencies point downwards in the diagram. `common` depends on nothing. `telemetry`
does not know about plugins. Plugins do not know about the pipeline, storage or the
collection: they hand content to their session. `malware_analysis` knows nothing of the rest
but `common`, and can be used by itself. `analysis` and `threat_intelligence` know events,
storage and configuration, but no plugin, and only the command line uses them.

## Lifecycle

1. **Load configuration.** The loader rejects duplicate keys and files over 1 MiB.
   Pydantic models validate the content and reject unknown keys. Relative paths are
   resolved against the configuration file's directory.
2. **Plan.** The registry looks up each enabled instance's plugin and validates its
   `settings` against the plugin's settings model; for HTTP this loads the profile.
   It checks the listen entries and sorts instances so that dependencies start first.
   Any error stops startup before a port is opened.
3. **Start.** The engine opens the sinks and starts the pipeline. If malware collection is
   enabled, it compiles the YARA rules and opens the quarantine; if that fails, startup
   stops. It creates the session manager and then starts each plugin with a `PluginContext`.
   When a plugin fails:
   - the error is recorded,
   - instances that depend on it are skipped,
   - the other plugins continue.

   If no plugin starts, the engine shuts down and reports an error.
4. **Run.** Listeners accept traffic. A health loop polls every plugin and the
   pipeline, and writes the status file atomically if one is configured.
5. **Stop** on SIGINT or SIGTERM:
   - plugins stop in reverse order, cancelling their handlers within a timeout,
   - sessions still open are closed with reason `shutdown`,
   - collected files that are waiting are stored, without analysing them,
   - the pipeline drains within `shutdown_timeout_seconds`,
   - the sinks are closed.

## Data flow of one TCP connection

1. The listener accepts the socket. The limiter checks it against total connections,
   connections per source and the per-source token bucket. A refused connection is
   closed at once and counted, and refusals are logged at a limited rate.
2. A session opens and emits `session.started` and then `connection.opened`.
3. The plugin's handler runs inside the session timeout. Reads are bounded by the
   idle timeout and the per-session byte limit. The handler emits events through the
   session.
4. When the handler finishes, or a limit, error or shutdown ends it, the listener
   emits `connection.closed` and then `session.ended`, each with a reason.

Content that a client sent as a file is handed to the session together with its event. If
malware collection is enabled, the collector queues it, stores it, has it analysed and
publishes a `sample.collected` event with the context of the first one.

UDP follows the same model. Datagrams from one source address and port share a
session, and idle sessions expire.

## Key design decisions

Each decision records the choice, the reason and its consequences.

**D1. Python with asyncio.** Python has the richest ecosystem for protocol parsing and
security tooling, and it is the language of most existing honeypots, which makes
contribution easier. asyncio handles tens of thousands of mostly idle connections in one
process. *Consequence:* CPU-heavy work, such as malware analysis, has to run in worker
processes.

**D2. Plugins as classes with declarative metadata.** The `PluginMetadata` dataclass
declares:
- protocols and default ports,
- interaction levels,
- a settings model,
- dependencies,
- resource needs,
- security requirements.

The registry validates the declaration before any code runs. Plugins are discovered
through Python entry points, so third parties can ship plugins as ordinary packages.

**D3. Restricted plugin context.** A plugin receives a `PluginContext` rather than
the engine. It can create listeners and sessions for its own instance and issue canary
tokens, but cannot
reach the pipeline, storage or other plugins. This keeps the API small and keeps
future process isolation possible.

**D4. Events only through sessions.** Every event is created by `Session.emit`, which
fills in the envelope: sensor, honeypot, instance, session id, transport, protocol,
source and destination. A plugin cannot emit an event without context, so every
record is attributable.

**D5. Validate events, truncate attacker strings.** Every payload is validated
against the schema for its event type, so malformed records never reach storage.
Attacker-controlled strings are truncated to fixed limits rather than rejected, so an
oversized input never causes an observation to be lost.

**D6. Non-blocking telemetry.** `emit()` never waits. Events go into a bounded queue.
When the queue is full, events are dropped and counted, and the drop is logged at a
limited rate. A slow sink must never slow down or stall a decoy service, because
that would be both a fingerprint and a denial-of-service vector.

**D7. SQLite and JSON Lines first.** Single-sensor deployments need no external
services. SQLite runs in WAL mode on a dedicated thread, and command-line tools read
it in read-only mode while the sensor is running. JSON Lines are easy to ship to any
log platform. The sink interface lets PostgreSQL, OpenSearch or a message bus be
added later without changes to the plugins.

**D8. h11 for HTTP parsing.** h11 is a small, strict, well-tested HTTP/1.1 state
machine with no I/O of its own. That makes it fit for hostile input, and it leaves
the honeypot in full control of response bytes, which realistic fingerprints
require. Full web frameworks were rejected: they normalise or reject unusual requests
before the honeypot can record them.

**D9. Data-driven application profiles.** Web applications are described in YAML
with template files, not code. New decoys need no programming, and their content can
be reviewed, so profiles stay consistent. Variables are escaped for the content type
they are rendered into.

**D10. Rule-based detection with bounded patterns.** Web attack classification uses named
rules, each with a category, a confidence level and an evidence excerpt, so every finding is
explainable. Every pattern is written to run in linear time and is tested against
adversarial input. *Consequence:* detection is signature-based. What several requests or
sessions show together is left to a separate layer on top of the events (D32).

**D11. Strict, immutable configuration.** Configuration is validated in full before
anything starts and cannot change while running. Typos fail loudly instead of
silently using defaults.

**D12. uv and a lockfile.** Dependency versions are locked, and the same lockfile
drives local development, CI and the container image.

**D13. asyncssh for SSH, on the platform's own sockets.** Key exchange, encryption
and authentication are too easy to get subtly wrong, and a mistake is both a
fingerprint and a risk, so SSH uses asyncssh rather than a custom implementation.
asyncssh expects to own its sockets; a small bridge instead hands it connections
accepted by the platform's TCP listener.
*Consequence:* admission control, timeouts, byte limits and session events work for
SSH exactly as for every other plugin. The algorithms offered are limited to those
asyncssh implements.

**D14. A simulated system written in Python.** Level 3 is a model, not a machine:
- the filesystem lives in memory and is copied per connection,
- the shell parses bash syntax itself,
- every command is a Python function.

No subprocess, container or real file is ever involved, so nothing an attacker types
can reach the host. All output and work per command line are bounded.
*Consequence:* commands behave like their real counterparts only as far as they are
implemented. Unusual commands, options and shell constructs reveal the emulation.

**D15. DNS answers only with authority.** The DNS honeypot serves its configured
zones and refuses everything else. It never forwards or resolves a query, so it
cannot be abused as an open resolver, and its UDP replies are truncated or dropped
to respect the amplification guard.

**D16. Database protocols implemented in the honeypot, not proxied.** Each database
decoy speaks its wire protocol itself and answers from in-memory data, instead of
fronting a real server. A real server would run what attackers send: `COPY ...
PROGRAM`, user-defined functions, modules and scripts. A model can record those and
refuse them convincingly.
*Consequence:* a decoy behaves like the real server only as far as it is
implemented. Rare statements, options and error paths reveal the emulation.

**D17. One SQL engine for two dialects.** MySQL and PostgreSQL share a lexer, a
parser and an engine for queries and data changes. A dialect supplies what differs:
quoting, error codes and messages, system tables, functions and result names. Each
protocol module handles the statements specific to its server, such as `SHOW`,
`COPY` or account management.
*Consequence:* a fix to the engine helps both decoys, and the dialect interface
keeps either server's quirks out of the other.

**D18. A copy of the decoy data per source address.** Each source address gets its
own copy of the decoy data, created on its first connection, bounded by a storage
quota and forgotten for the least recently seen source when too many are tracked.
Attackers see their own changes on reconnecting, which ransom and persistence bots
check, while one attacker can never see or destroy what another left, nor exhaust
memory.

**D19. Hashed logins checked against candidates.** Protocols that hash the password
on the client never reveal it. The decoys check the client's proof against the
passwords of the credential rules, common passwords and the username, and record a
password only when one matches.
*Consequence:* passwords outside that list are recorded as null for MySQL's native
authentication, PostgreSQL's `md5` and `scram-sha-256`, and MongoDB's SCRAM. The
MySQL and PostgreSQL decoys can instead ask for clear-text passwords, which records
all of them. The SMB and RDP honeypots check NTLMv2 answers the same way and also
record every answer as a hash in hashcat's format, which can be cracked offline. The
VNC honeypot checks answers against the rules' passwords and common passwords, and
records them in John the Ripper's format.

**D20. SMB without signing, as guest sessions.** The SMB honeypot implements SMB 2.0.2
and 2.1, NTLM and the server service of DCE/RPC itself, like the database protocols.
A session key comes from the password, which the honeypot usually does not know, so
it cannot sign. Accepted logins are therefore guest sessions, which need no signing.
SMB1 and SMB 3 are not offered.
*Consequence:* scanners, attack tools and clients that accept guest sessions reach
the shares. Recent Windows clients refuse guest sessions and unsigned traffic, so
they stop after the login, which is still recorded.

**D21. RDP stops at the login.** The RDP honeypot implements the connection request,
TLS and CredSSP, which carries the NTLM login of Network Level Authentication, and
refuses every login. CredSSP sends the password only after NTLM succeeds, which needs
the password the honeypot does not know, and a desktop session would need the rest
of RDP: MCS, licensing, capabilities and graphics.
*Consequence:* every NLA login is recorded with its hash, and clients without NLA
are recorded up to the settings they send, which is where BlueKeep scans show. No
client ever sees a desktop. VNC, whose logins the honeypot can accept, shows a
plain desktop instead.

**D22. An MQTT broker that relays nothing.** A broker's job is to pass messages
between clients, which would let a botnet use the honeypot to command its bots. The
MQTT honeypot delivers a message only back to the connection that published it, and
keeps the retained messages a client publishes for that connection only.
*Consequence:* a client sees its own messages and the decoy devices, as on a quiet
broker, but two clients never see each other. An attacker who connects twice can
tell that the second connection does not see what the first published.

**D23. CoAP replies in blocks that fit the budget.** CoAP devices are abused to
amplify reflection attacks, because a small request can return a long resource list.
The CoAP honeypot keeps to the amplification guard of the UDP listener by offering the
largest block that fits, instead of dropping the reply. It never sends the
notifications that observing a resource would bring, since those cost a spoofed
source nothing.
*Consequence:* clients that support block-wise transfer, as scanners do, get
everything in more round trips. A client that does not support it sees only the
start of a long resource.

**D24. A UPnP router that forwards nothing.** Attackers use exposed UPnP to turn
routers into proxies and to open ports to hosts behind them. The UPnP honeypot accepts
such port mappings and lists them afterwards, but keeps them only in memory. It
accepts event subscriptions and never sends an event, and it refuses host names it
would have to resolve.
*Consequence:* an attacker who checks a mapping by connecting to it finds the port
closed, and a subscriber never gets the first event UPnP promises. Both reveal the
decoy, but only after the attempt is recorded.

**D25. Injected commands run in the simulated shell.** Most attacks on routers and
cameras are one web request that injects a command, and the command is what is worth
recording. The device web interface honeypot therefore runs it in the shell that SSH
and Telnet use, on an embedded system, and shows the output where the real device
would. Each source address keeps its files between requests, because exploits write a
file with one request and read or run it with the next.
*Consequence:* checks such as writing a file to the web root succeed, so attackers go on
to send their real commands. One device answers for the flaws of several makers, which
no real device does, and the downloads the commands start always fail.

**D26. One simulated process behind the industrial protocols.** An operator who reads a
plant over two protocols sees the same values, so decoys that make them up separately
give themselves away. A device profile therefore describes the process once and gives each
value an address per protocol. Values are a function of the time and of the settings, so
honeypots with the same profile agree without sharing state. Writes are kept for each
source address, and the process it sees reacts to them.
*Consequence:* an attacker who stops a pump sees the flow stop, but only on the protocol
they used, and others see no change. The process has no inertia or alarms, which someone who
knows the plant would notice.

**D27. Canary tokens recognised in the session layer.** A stolen credential is worth
following only if its use is noticed wherever it happens. Every event passes through
`Session.emit`, so that is where tokens are looked for, and no plugin has to know about
them. Issued tokens are found by looking up the words of an event, whose cost does not grow
with their number. Planted tokens may be any text and are searched for one by one, so their
number is limited.
*Consequence:* a token is found only where an event shows it: not in the content of files,
which events describe by hash, nor in text beyond the limits of an event. Issued tokens are
remembered by one sensor until it stops.

**D28. Containers as simulated systems on a simulated host.** Attackers use an open Docker
or Kubernetes API to run commands and then to take over the machine below. Running real
containers would need the engine that must never be within reach of the honeypot. A
container is therefore a simulated system of its own, and what it mounts from its host
belongs to a second one, on which an escape lands. Both honeypots share this, and the rules
that recognise escapes and miners.
*Consequence:* images are only names. The program of an unknown image is assumed to run and
prints nothing, and what attackers download never arrives.

**D29. One locked-down process for each sample.** Programs that read hostile files are
attacked through them. Each sample is therefore analysed in a new process that reads the
sample from its standard input, gives up files, sockets, child processes and disk writes
with resource limits, and only then looks at it. YARA-X does the scanning and reads program
headers: it is written in Rust and is the successor of YARA. Its report is validated as if
it came from the network. *Consequence:* starting a process costs about a tenth of a second
for each sample. The limits work without privileges on any Linux, but are weaker than a
separate user or a virtual machine. YARA-X generates machine code, which systems that forbid
writable and executable memory refuse.

**D30. Collection is off by default and stores encoded files.** Keeping malware is a
decision with legal and practical consequences, so the operator has to make it. Stored files
are encoded, not to hide them, but so that nothing runs them by accident and virus scanners
leave them alone. Attackers decide what arrives, so number and size are limited, also for
each source. *Consequence:* an attacker can use up the room for new samples from many
addresses. What finds no room is still analysed and recorded.

**D31. Files from commands, not downloads.** Attackers write programs through the shell:
with `echo` and `base64`, through `scp`, SFTP and the input of commands, or with statements
of databases. The simulated filesystem notes what is written and reports it when the file is
complete. What `wget` and `curl` would fetch is not collected: a honeypot that connects to
addresses attackers choose could be used against others, and tells them that it is one.
*Consequence:* most droppers are collected and their next stage is not. Its address is
recorded, so an analyst can decide to get it elsewhere.

**D32. Analysis on demand, outside of the sensor.** Links between sessions are often clear
only hours later, and rules improve. Investigations are therefore computed from the recorded
events when somebody asks, and not stored. The sensor stays simple, an attacker has no
further code to attack in it, and new rules apply to old events. *Consequence:* a command
reads all events of a period each time, which takes seconds for some hundred thousand. There
are no alerts. A dashboard over many sensors will need stored results.

**D33. An address links nothing by itself.** Many clients share addresses, and addresses
change hands, so grouping by address alone would put strangers into one story. Sessions are
linked by a key, a file, a server, a token or, for one address, by the same behaviour or by
being close in time. Each link has reasons and a confidence, and what very many sources
share is ignored. *Consequence:* one attacker who uses several addresses and tools appears
in several investigations. That is an incomplete picture, but not a wrong one.

**D34. Scores as sums of named factors.** A learned model would need labelled data that does
not exist here, and could not say why. A score adds a weight for each behaviour, reduced
when it is uncertain, and lists the events behind it. Repetition does not raise it, so a
scanner gains nothing by being noisy. *Consequence:* the weights are judgements. The score
orders investigations and is no probability, and what services say does not change it.

**D35. Services are asked by commands, never by the sensor.** A honeypot that connects to
the outside could be used against others and reveals itself. Lookups also tell a service,
and those it shares with, what was seen. So only commands that a person or a timer starts
connect to services, each type of indicator must be allowed for each service, and what could
describe the operator is held back. Feeds are downloaded and compared locally.
*Consequence:* events hold no verdicts of services, and enrichment works best on a second
machine.

## Interaction levels

| Level | Meaning | Status |
|---|---|---|
| 1 | Protocol-level responses (banners, static pages) | Implemented (HTTP `nginx-default` and `router`) |
| 2 | Simulated application state and logic | Implemented (HTTP application profiles, DNS, the database honeypots, credential capture on SSH, Telnet and FTP, mail: SMTP, POP3 and IMAP, SMB file shares, RDP and VNC login capture, the VNC desktop, the MQTT broker, the CoAP device, the UPnP router, device web interfaces, the Modbus, S7comm and BACnet devices, cloud metadata, S3) |
| 3 | Simulated operating system, filesystem and shell | Implemented (SSH, Telnet, FTP, commands injected into device web interfaces, containers of Docker and Kubernetes) |
| 4 | Disposable, isolated real environment | Planned |

Plugins declare the levels they support, and each running instance reports the one
it provides. The registry refuses a plugin that declares it executes untrusted code
unless level 4 is among its supported levels.

## Target architecture

The full design grows the monolith into a control plane, a deception plane and an
intelligence layer:

- **Control plane:** a management API with authentication, role-based access control
  and audit logging; plugin and deployment management. *Planned.*
- **Deception plane:**
  - protocol honeypots (SSH, Telnet, FTP, DNS, SMTP, POP3, IMAP, SMB, RDP, VNC, MQTT,
    CoAP, UPnP, device web interfaces, Modbus, S7comm, BACnet, Docker, Kubernetes and
    more),
  - database, IoT, industrial control system and cloud decoys,
  - malware collection,
  - client honeypots.

  *HTTP, SSH, Telnet, FTP, SMTP, POP3, IMAP, SMB, RDP, VNC, MQTT, CoAP, UPnP, DNS,
  device web interfaces, Modbus, S7comm, BACnet, cloud metadata, S3, Docker, Kubernetes and
  the MySQL, PostgreSQL, Redis, MongoDB and Elasticsearch decoys implemented, as well as
  malware collection with static analysis; the rest planned.*
- **Telemetry:** a common event pipeline. *Implemented for a single sensor;
  forwarding to a central collector is planned.*
- **Intelligence:**
  - behaviour analysis,
  - cross-protocol correlation,
  - MITRE ATT&CK mapping,
  - threat intelligence enrichment,
  - risk scoring with traceable evidence.

  *Implemented as commands on the database of one sensor.*
- **Dashboard:** investigation views over real backend data. *Planned.*
- **Distributed deployment:** many sensors reporting to one central service. *Planned.*

## Known limitations

- One process hosts every plugin. Plugins are isolated from each other's failures but
  not from each other's memory. Process-per-plugin isolation is planned.
- Only HTTP/1.1 is served. HTTP/2 and HTTP/3 clients fall back to HTTP/1.1 or fail.
- The simulated shell does not evaluate `if`, `while`, `until` or `case`: their
  bodies run once. On SSH, Telnet and FTP, changes to the simulated system last only as
  long as the connection.
- Collected files are not run, so their behaviour is not observed, and files that attackers
  try to download are not collected.
- Detection is signature-based and works on single requests. Investigations look at several
  sessions together, but only when a command is run, and only at one database.
- The SQL engine has no recursive common table expressions, window functions,
  stored procedures or triggers, and `ROLLBACK` ends a transaction without undoing
  its changes.
- There is no management API or dashboard. Data is inspected with the command line,
  or by consuming the JSON Lines and SQLite outputs.
