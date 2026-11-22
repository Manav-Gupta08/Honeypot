# Honeypot

Honeypot is a modular, multi-protocol honeypot and deception platform written in
Python. It runs decoy network services, records everything attackers do against them
as structured events, and classifies what it sees.

Every protocol is a plugin. All plugins share one engine for connection handling, rate
limiting, sessions, health reporting and event delivery. Adding a service therefore
means writing protocol behaviour, not infrastructure.

> **Status: early development (0.1.0).** The platform core and one complete
> honeypot (HTTP/HTTPS) are implemented and tested. Further protocols, analytics, a
> dashboard and distributed deployment are planned; see the
> [roadmap](docs/roadmap.md). Only features described as implemented below exist.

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
- **Event pipeline.** A versioned, validated event schema with 13 event types. Events
  go through a non-blocking bounded queue with de-duplication, enrichment, batching
  and retries. They are delivered to console, JSON Lines and SQLite sinks.
- **HTTP honeypot** (interaction levels 1 and 2):
  - Serves data-driven application profiles. Built in are `nginx-default` and
    `wordpress`.
  - Captures login attempts from forms, HTTP Basic authentication and WordPress
    XML-RPC (including `system.multicall`).
  - Records uploaded files by hash.
  - Classifies web attacks with over 40 detection rules: SQL injection, XSS,
    traversal, file inclusion, SSRF, command injection, template and expression
    injection, XXE, deserialization, Log4Shell and authentication bypass tricks.
  - Recognises reconnaissance, proxy probes and common scanning tools.
- **Command-line interface** to run honeypots, validate configuration, inspect
  plugins, browse recorded sessions and events, and check health.
- **Container image** that runs as a non-root user on a read-only filesystem.

Nothing an attacker sends is executed, fetched, resolved or stored as a file. Uploads
are recorded only as a hash and a short preview.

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
```

To serve a WordPress site instead, or to run several honeypots, use a configuration
file:

```console
$ cp configs/honeypot.example.yaml configs/honeypot.yaml
$ uv run honeypot config validate configs/honeypot.yaml
$ uv run honeypot run --config configs/honeypot.yaml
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
| `honeypot run [NAME...] [--config FILE] [--listen HOST:PORT]` | Run honeypots in the foreground until SIGINT or SIGTERM |
| `honeypot config validate FILE` | Validate a configuration, including plugin settings and profiles |
| `honeypot plugins list` | List installed plugins |
| `honeypot plugins show PLUGIN` | Show a plugin's metadata and settings schema |
| `honeypot sessions list [--honeypot NAME] [--source-ip IP]` | List recorded sessions |
| `honeypot sessions show SESSION_ID` | Show the timeline of one session (an id prefix is enough) |
| `honeypot events list [--type TYPE] [--source-ip IP] [--json]` | List recorded events |
| `honeypot health --status-file FILE` | Exit 0 if the engine is running and healthy |

The `sessions` and `events` commands read the SQLite database given by `--database`,
or by the SQLite sink of `--config`, and open it read-only. Exit codes: `0` success,
`1` runtime failure, `2` invalid usage or configuration.

## Documentation

| Document | Contents |
|---|---|
| [Installation](docs/installation.md) | Installing from source, as a package or as a container |
| [Configuration](docs/configuration.md) | Every configuration key and its default |
| [Deployment](docs/deployment.md) | Running safely on a network: isolation, egress, hardening |
| [HTTP honeypot](docs/protocols/http.md) | Profiles, credential capture and detection rules |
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
