# Competitive analysis

This document surveys established open-source honeypots and explains where Honeypot
aims to add value. The facts below come from each project's official repository and
documentation. Mature projects add features over time, so check the current state
before relying on a detail. The comparisons are qualitative. They are not benchmarks,
and they do not claim that another project cannot do something through extensions.

No code from these projects is used in Honeypot.

## Projects

### Cowrie

- **Repository:** https://github.com/cowrie/cowrie
- **Documentation:** https://docs.cowrie.org/
- **Licence:** BSD-3-Clause
- **Language:** Python (Twisted)
- **Scope:** SSH and Telnet.
- **Interaction:**
  - medium interaction through an emulated shell and fake filesystem,
  - high interaction in proxy mode, which relays sessions to real backend systems.
- **Data:**
  - login attempts,
  - commands,
  - complete session recordings that can be replayed,
  - files transferred by SFTP or SCP and downloaded with tools like `wget`.

  JSON logging and many output plugins.
- **What it teaches:** credible shell emulation is a large body of work, much of it
  in the details: command output, filesystem contents and timing. Session recording
  is very valuable for analysis.
- **Limitations relative to our goals:** single-protocol focus. Correlation with
  other services happens outside the tool.

### Dionaea

- **Repository:** https://github.com/DinoTools/dionaea
- **Licence:** GPL-2.0
- **Language:** C core with Python service modules
- **Scope:** malware capture by emulating services that are often exploited. Modules
  include SMB, HTTP, FTP, TFTP, MSSQL, MySQL, SIP, MQTT, Memcache, MongoDB, PPTP,
  UPnP and printer services.
- **Data:**
  - captured binaries,
  - shellcode analysis through libemu,
  - incident logging to JSON, SQLite and hpfeeds,
  - optional submission to external services.
- **What it teaches:** emulating a vulnerability well enough to receive a payload,
  then handling that payload safely, is a pipeline of its own.
- **Limitations relative to our goals:** analytics and management are left to
  external tools.

### Conpot

- **Repository:** https://github.com/mushorg/conpot
- **Licence:** GPL-2.0
- **Language:** Python
- **Scope:** industrial control systems. Protocols include:
  - Modbus, S7comm, BACnet, EtherNet/IP,
  - IEC 60870-5-104, DNP3, IEC 61850 GOOSE, ICCP, OPC UA,
  - IPMI, KNXnet/IP, HART-IP, Kamstrup meter protocols,
  - SNMP, HTTP, FTP and TFTP.
- **Interaction:** template-based device profiles that define a consistent simulated
  device across protocols, with a proxy mode for real devices.
- **What it teaches:** one device model shared by every protocol keeps the deception
  consistent. Ready-made templates lower the barrier to deployment.
- **Limitations relative to our goals:** limited to industrial systems.

### OpenCanary

- **Repository:** https://github.com/thinkst/opencanary
- **Licence:** BSD-3-Clause
- **Language:** Python (Twisted)
- **Scope:** a lightweight multi-protocol sensor aimed at detecting intruders inside
  private networks. Modules include:
  - FTP, HTTP and HTTPS, an HTTP proxy, SSH, Telnet,
  - MySQL, MSSQL, Redis, MongoDB,
  - RDP, VNC, SIP, SNMP, NTP, TFTP, Git,
  - LLMNR, a generic TCP banner,
  - Windows file shares (through Samba),
  - port scan detection (through iptables).
- **Data:** alerts by log file, syslog, email, webhooks and similar channels. The
  emphasis is on high-signal alerting rather than deep interaction.
- **Related:** the same authors publish Canarytokens
  (https://github.com/thinkst/canarytokens), a separate service that makes tokens which
  report their own use, such as web addresses and documents.
- **What it teaches:** configuration-driven deployment and low resource use. For
  internal-network canaries, a single alert is already valuable.
- **Limitations relative to our goals:** low interaction by design. Limited
  capture of attacker behaviour.

### Heralding

- **Repository:** https://github.com/johnnykv/heralding
- **Licence:** GPL-3.0
- **Language:** Python (asyncio)
- **Scope:** credential capture. Protocols:
  - FTP, Telnet, SSH, HTTP, HTTPS,
  - POP3, POP3S, IMAP, IMAPS, SMTP, SMTPS,
  - VNC, PostgreSQL, MySQL, SOCKS5, RDP.
- **Data:** credentials and session summaries in CSV and JSON.
- **What it teaches:** one narrow job, done across many protocols, gives very
  consistent data.
- **Limitations relative to our goals:** authentication only. No interaction after
  login.

### T-Pot

- **Repository:** https://github.com/telekom-security/tpotce
- **Licence:** GPL-3.0
- **Form:** a distribution rather than a single honeypot.
- **Scope:** Docker images for more than 20 honeypots, including Cowrie, Dionaea,
  Conpot, Heralding, SNARE/TANNER and many others. Combined with:
  - the Elastic Stack for storage and dashboards,
  - Suricata for network monitoring,
  - an animated attack map,
  - supporting tools.
- **Deployment:** standalone, or distributed as hives and sensors. The documentation
  asks for at least 8 to 16 GB of RAM and 128 GB of disk, plus unfiltered outbound
  internet access during installation.
- **What it teaches:** operators value one installation that bundles many decoys, and
  central dashboards make the data useful.
- **Limitations relative to our goals:**
  - each bundled honeypot keeps its own data model, configuration and runtime,
  - correlation depends on log normalisation after the fact,
  - the resource needs are significant.

### Glastopf, SNARE and TANNER

- **Repositories:**
  - https://github.com/mushorg/glastopf (GPL-3.0)
  - https://github.com/mushorg/snare (GPL-3.0)
  - https://github.com/mushorg/tanner
- **Scope:** web application honeypots. The Glastopf README recommends its successors
  SNARE (the web front end) and TANNER (the analysis back end).
- **What it teaches:**
  - separating a web decoy's presentation from its attack analysis,
  - cloning real sites to make them believable,
  - emulating responses to the attack being attempted.

## Comparison

| Capability | Cowrie | Dionaea | Conpot | OpenCanary | Heralding | T-Pot | Honeypot today | Honeypot target |
|---|---|---|---|---|---|---|---|---|
| SSH and Telnet | Strong | No | No | Basic | Credentials | Via Cowrie | Credentials, simulated shell | Isolated real systems (phase 13) |
| Web | No | Basic | Basic | Basic | Credentials | Via components | Profiles, credentials, attack classification | Broader profiles |
| Email | Not listed | Not listed | Not listed | Not listed | Credentials | Via components | SMTP with message recording, POP3 and IMAP with decoy mailboxes | More mail behaviour |
| File sharing (SMB) | No | Exploit emulation and payload capture | No | Through Samba | No | Via components | SMB 2 with NTLM hashes, decoy shares, transfer recording and RPC share listing | More SMB behaviour |
| Remote desktop (RDP, VNC) | Not listed | Not listed | Not listed | Basic | Credentials | Via components | RDP with NTLM hashes and BlueKeep scan detection, VNC with password hashes, keystrokes and clipboard text | More remote desktop behaviour |
| IoT and messaging | No | MQTT among its services | No | Not listed | Not listed | Via components | MQTT broker with decoy devices, CoAP device, UPnP router and web interfaces of a router, camera and NAS; device takeover, known exploit and download detection | Further protocols, such as RTSP |
| Databases | No | Selected | No | Selected | Credentials | Via components | MySQL, PostgreSQL, Redis, MongoDB, Elasticsearch with per-source data and attack detection | More engines |
| Industrial | No | No | Strong | No | No | Via Conpot | Modbus, S7comm and BACnet with device profiles, one simulated process that reacts to writes, program block recording and write detection | Further protocols, such as EtherNet/IP and IEC 60870-5-104 |
| Cloud and containers | Not listed | Not listed | Not listed | Not listed | Not listed | Not compared | Cloud metadata, S3, Docker and Kubernetes with made-up credentials that are recognised when used, simulated containers and escape detection | Container registries, dashboards and build servers |
| Malware capture | Downloads | Strong | No | No | No | Via components | Quarantine for the files every honeypot receives, static analysis and YARA rules; addresses in download commands are not fetched | Dynamic analysis in isolation |
| Common event schema | Own | Own | Own | Own | Own | Normalised in the pipeline | Yes | Yes |
| Cross-protocol correlation | No | No | No | No | No | Through dashboards | Sessions of every protocol linked with reasons and a confidence, behaviours, ATT&CK techniques and explained scores | Across sensors (phase 12) |
| Plugin model | Commands and outputs | Modules | Protocol modules | Modules | Capabilities | Containers | Validated plugins with entry points | Plus isolation |
| Distributed deployment | External | External | External | External | External | Built in | No | Phase 12 |

## Where Honeypot can add value

1. **One data model across every protocol.** Every plugin emits the same validated,
   versioned events through one session model. Correlation is then a query, not a
   log-normalisation project.
2. **Infrastructure written once.** Limits, timeouts, amplification guards, TLS,
   health and telemetry are shared. A new protocol inherits them and is held to the
   same security bar.
3. **Explainable classification.** Findings carry a rule id, a confidence level and
   evidence. Investigations keep this property: every link between sessions has its
   reasons, and every point of a score traces back to recorded events.
4. **Light footprint.** A single sensor needs Python and SQLite, not a search cluster.
   Larger deployments can add backends through the sink interface.
5. **Security of the honeypot itself.** Nothing an attacker sends is executed or fetched,
   and files are stored only on request and in a form that cannot run. Each of these
   guarantees is backed by a test.

## Where existing projects are ahead

Honeypot is young. Cowrie's shell emulation, Dionaea's exploit emulation, Conpot's
industrial protocol coverage and T-Pot's breadth and dashboards are the product of
many years of work. Honeypot does not claim parity in those areas. The
[roadmap](roadmap.md) lists what will be built, and a protocol is listed as
supported only once it passes meaningful protocol tests.
