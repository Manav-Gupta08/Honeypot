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
- DNS honeypot over UDP and TCP: authoritative answers for configured zones with
  wildcards, CNAME chains, negative answers and EDNS. It refuses recursion and zone
  transfers, recognises fingerprinting and open resolver probes, and truncates or
  suppresses UDP replies to stay within the amplification guard.
- Simulated Linux system shared by SSH, Telnet and FTP: system profiles, a per-session
  in-memory filesystem with quotas, and a bash-like shell with loops, arithmetic,
  redirections, pipelines and scripts. Commands are implemented in Python and tagged
  by intent. Nothing is executed on the host and nothing reaches the network.
- Credential rules that decide which logins succeed on SSH, Telnet and FTP.
- HTTP profiles `phpmyadmin`, `router` and `api-gateway`, and JSON login capture.
- Event schema 1.1: `client.identified` and `query.received` events, and the
  `key_fingerprint` and `prompt` fields. Events of version 1.0 are still read.
- Dependency on asyncssh for the SSH protocol, which provides key exchange,
  encryption and authentication. It runs on connections accepted by the platform's
  own listener, so all limits and session events still apply.

### Changed

- A plugin may declare the same protocol name once per transport, so one plugin can
  serve a protocol over both TCP and UDP.
- The container image and compose file publish the new services, and the compose
  memory limit is 512 MiB.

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
