# Changelog

All notable changes to this project are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
