# Development

## Prerequisites

- Python 3.11, 3.12 or 3.13
- [uv](https://docs.astral.sh/uv/)
- Optional: Docker, to build the container image

## Setup

```console
$ git clone <repository-url> honeypot
$ cd honeypot
$ uv sync
```

`uv sync` creates `.venv` with the package installed in editable mode, plus the
development tools: pytest, pytest-asyncio, trustme, ruff, mypy and type stubs, and
the client libraries the integration tests drive the honeypots with: PyMySQL,
psycopg, redis-py, PyMongo, smbprotocol, paho-mqtt, aiocoap, pymodbus,
python-snap7, bacpypes3, boto3 and the Python clients of Docker and Kubernetes. If you need a specific interpreter, uv can install it: `uv sync --python 3.11`.

## Everyday commands

| Task | Command |
|---|---|
| Run all tests | `uv run pytest` |
| Run one suite | `uv run pytest tests/unit` |
| Lint | `uv run ruff check .` |
| Format | `uv run ruff format .` |
| Type check | `uv run mypy` |
| Run the HTTP honeypot | `uv run honeypot run http` |
| Run with a configuration | `uv run honeypot run --config configs/honeypot.example.yaml` |

Continuous integration runs the same commands, on Python 3.11, 3.12 and 3.13, and
builds and smoke-tests the container image.

## Repository layout

```
src/honeypot/
  common/          errors, text escaping, time and output helpers
  config/          configuration models and loader
  telemetry/       event schema, pipeline, enrichers, sinks
  storage/         SQLite schema and access
  sessions/        session manager, canary tokens
  network/         TCP/UDP listeners, limits, TLS, framed streams
  plugins/         plugin contract, NetworkHoneypot, registry
  core/            engine, health, logging setup
  collection/      collector, quarantine, sample index and commands
  malware_analysis/  static analysis and the process it runs in
    rules/         built-in YARA rules
  analysis/        links between sessions, behaviours, ATT&CK mapping, scores, commands
  threat_intelligence/
                   sharing rules, services, feeds, cache, STIX export and commands
  deception/auth.py  credential rules and login recording
  deception/web/   detection rules, form parsing
    http/          HTTP honeypot plugin, server, profiles
  deception/system/, deception/shell/
                   simulated filesystem and shell
  deception/remote/  SSH, Telnet, FTP, RDP and VNC honeypots
  deception/mail/  SMTP, POP3 and IMAP honeypots, decoy mailboxes, message parsing
  deception/files/smb/
                   SMB honeypot: SMB2, DCE/RPC and the share trees
  deception/ntlm.py, deception/windows.py
                   NTLM and SPNEGO, and the imitated Windows host, for SMB and RDP
  deception/iot/mqtt/
                   MQTT honeypot: codec, detection rules and the broker
  deception/iot/coap/
                   CoAP honeypot: codec, detection rules and the device
  deception/iot/upnp/
                   UPnP honeypot: SSDP, SOAP, detection rules and the router
  deception/iot/web/
                   device web interface honeypot: devices, pages and known exploits
  deception/ics/   device profiles and the simulated process
    modbus/, s7comm/, bacnet/
                   industrial honeypots: codec, settings and the device
  deception/cloud/ made-up credentials and simulated containers
    metadata/, s3/, docker/, kubernetes/
                   cloud honeypots
  deception/infrastructure/
                   DNS honeypot
  deception/database/
                   shared state, quotas, SCRAM and TLS certificates
    sql/           SQL lexer, parser, engine and classification
    mysql/, postgresql/, redis/, mongodb/, elasticsearch/
                   database honeypot plugins
  cli.py           command-line interface
tests/
  unit/            pure logic, no sockets
  integration/     real sockets, engine, CLI
  security/        ReDoS, output escaping, no outbound activity
  end_to_end/      the installed command run as a subprocess
configs/           example and container configurations
deployment/        compose file
docs/              documentation
```

## Dependencies

Runtime dependencies are deliberately few:

| Package | Why |
|---|---|
| pydantic | Validation of configuration, plugin settings and events with clear error messages |
| PyYAML | Configuration and profile files (safe loader only) |
| h11 | Strict HTTP/1.1 parsing without I/O, so the honeypot controls every response byte |
| asyncssh | The SSH protocol: key exchange, encryption and authentication. |
| cryptography | TLS certificates that honeypots generate for themselves. asyncssh depends on it as well. |
| yara-x | YARA rules, and parsers for ELF and PE files written in Rust. Used only by malware collection and the `samples` commands. |

Everything else comes from the standard library: asyncio, ssl, sqlite3,
xml.etree.ElementTree (after DOCTYPE and entity declarations are rejected), and
importlib.metadata. A new runtime dependency needs a justification in the pull
request.

To add or upgrade a dependency, edit `pyproject.toml` and run `uv lock`. Commit
`uv.lock` with the change.

## Conventions

- Full type annotations. `mypy --strict` runs on both `src` and `tests`.
- Keep modules small with one responsibility, and keep dependencies between packages
  pointing in one direction (see [architecture](architecture.md#modules)).
- Configuration and data models are immutable pydantic models with
  `extra="forbid"`.
- Never block the event loop. Run blocking file or database work in a thread
  (`asyncio.to_thread` or a dedicated executor).
- Every value received from the network is untrusted. Bound it, validate it, and
  escape it before display.
- Log operational problems. Record attacker activity as events.

## Adding a YARA rule

Built-in rules are in `src/honeypot/malware_analysis/rules/`. A rule needs a `description`,
a `severity` and a `category` in its metadata, and a `family` only if it asks for several
strings that belong together. Write rules from public descriptions, not from copied rule
sets, whose licences differ. Add a sample that matches to `test_rules_match` in
`tests/unit/test_scanner.py`, made of the few strings the rule needs, and check that
`test_harmless_files_match_nothing` still passes. Never add real malware to the repository.

## Mapping a new finding

When a honeypot gets a new rule or category, say what it means in
`src/honeypot/analysis/classification.py`: the behaviour, and the ATT&CK techniques it is an
instance of or, with a `?`, suggests. A rule needs an entry of its own only if it says more
than its category. Tests fail for a documented category without a meaning and for a
technique that is missing in `src/honeypot/analysis/attack.py`. Take names and tactics there
from the version of ATT&CK that the file states.

## Releasing

1. Update `__version__` in `src/honeypot/__init__.py` and the image tag in
   `deployment/compose.yaml`.
2. Move the "Unreleased" entries in `CHANGELOG.md` under the new version.
3. Make sure CI passes, then tag the release commit.
