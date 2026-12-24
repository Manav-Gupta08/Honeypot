# Plugin development

Every honeypot is a plugin. This guide explains the plugin contract, walks through a
complete example, and lists what a plugin needs before it can be merged or published.

## Concepts

- **Plugin class:** a subclass of `HoneypotPlugin` with a class attribute `metadata`.
  Network services subclass `NetworkHoneypot`, which already implements listeners,
  startup, shutdown and health reporting.
- **Metadata:** a `PluginMetadata` declaration that the registry validates before any
  plugin code runs.
- **Settings model:** a pydantic model that validates the instance's `settings`
  mapping from the configuration.
- **Context:** a `PluginContext` passed to the constructor. It is the plugin's only
  access to the platform.
- **Session:** each connection (TCP) or flow (UDP) gets a `Session`. The plugin
  reports what happens by calling `session.emit(...)`.

## Example: a banner service

This plugin answers TCP connections with a configurable banner. It records each line
the client sends, and records lines that look like `USER` and `PASS` commands as
login attempts.

```python
"""A line-based banner honeypot."""

from pydantic import BaseModel, ConfigDict, Field

from honeypot.common.errors import PluginError
from honeypot.network.tcp import TCPConnection
from honeypot.plugins import (
    InteractionLevel,
    NetworkHoneypot,
    PluginCategory,
    PluginContext,
    PluginMetadata,
    ProtocolSpec,
)
from honeypot.sessions.manager import Session
from honeypot.telemetry.events import EventType, Transport

MAX_LINES = 50


class BannerSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    banner: str = Field(default="220 mail.example.com ESMTP ready", max_length=200)


class BannerHoneypot(NetworkHoneypot):
    metadata = PluginMetadata(
        id="banner",
        name="Banner honeypot",
        version="0.1.0",
        description="Sends a banner and records the lines a client sends back.",
        category=PluginCategory.NETWORK,
        protocols=(ProtocolSpec(name="banner", transport=Transport.TCP, default_port=2525),),
        interaction_levels=frozenset({InteractionLevel.BASIC}),
        settings_model=BannerSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, BannerSettings):
            raise PluginError("banner honeypot received settings of the wrong type")
        self._banner = context.settings.banner.encode() + b"\r\n"

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.BASIC

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        await connection.write(self._banner)
        buffer = b""
        username = ""
        for _ in range(MAX_LINES):
            while b"\n" not in buffer:
                chunk = await connection.read()
                if not chunk:
                    return
                buffer += chunk
            raw, buffer = buffer.split(b"\n", 1)
            line = raw.rstrip(b"\r").decode("utf-8", errors="backslashreplace")
            verb, _, argument = line.partition(" ")
            if verb.upper() == "USER":
                username = argument
            elif verb.upper() == "PASS":
                session.emit(
                    EventType.AUTHENTICATION_ATTEMPT,
                    {"method": "plaintext", "username": username, "password": argument},
                )
            else:
                session.emit(EventType.COMMAND_EXECUTED, {"command": line})
            await connection.write(b"500 Command not recognized\r\n")
```

Points to notice:

- **Bounded loops and buffers.** The connection already enforces the idle timeout and
  the per-session byte limit: `read()` raises when either is exceeded, and the
  listener ends the session with the right reason. The plugin still caps the number
  of lines it processes, so one session cannot run forever.
- **Decoding never fails.** `backslashreplace` keeps undecodable bytes visible
  without raising.
- **No error handling for the network.** Connection resets, timeouts and limits are
  handled by the listener. Let those exceptions propagate. Any other exception is
  logged and ends only this session, with reason `handler_error`.
- **Events, not logs.** Attacker activity goes into events. Use `self.context.logger`
  only for operational messages, such as which profile was loaded.

## Registering the plugin

Third-party plugins are discovered through the `honeypot.plugins` entry point group.
In the plugin package's `pyproject.toml`:

```toml
[project.entry-points."honeypot.plugins"]
banner = "honeypot_banner:BannerHoneypot"
```

Once the package is installed in the same environment, `honeypot plugins list` shows
the plugin and a configuration can use it:

```yaml
honeypots:
  - plugin: banner
    listen:
      - host: 0.0.0.0
        port: 2525
    settings:
      banner: "220 mx1 ESMTP Postfix"
```

A plugin that cannot be imported or fails validation does not prevent other plugins
from loading. It is reported by `honeypot plugins list` and in the log.

Built-in plugins are listed in `BUILTIN_PLUGINS` in `honeypot/plugins/registry.py`.

## Metadata reference

| Field | Required | Rules |
|---|---|---|
| `id` | yes | Lowercase identifier: a letter, then up to 31 letters, digits, `_` or `-`. Used as `plugin:` in configuration. |
| `name` | yes | Human-readable name, not empty. |
| `version` | yes | Semantic version of the plugin, for example `1.2.0`. |
| `description` | yes | One sentence. |
| `category` | yes | A `PluginCategory`: `network`, `web`, `database`, `iot`, `ics`, `cloud`, `infrastructure`, `malware` or `client`. |
| `protocols` | yes | At least one `ProtocolSpec(name, transport, default_port)`. A name may appear once per transport, so one plugin can serve the same protocol over TCP and UDP. A listen entry without `protocol` applies to every protocol, so a plugin with two protocols on one transport, such as SMB, needs one listen entry per protocol. |
| `interaction_levels` | yes | The `InteractionLevel` values the plugin can provide. |
| `settings_model` | no | A pydantic model class. Defaults to a model that accepts no settings. |
| `dependencies` | no | Ids of plugins that must start before this one. |
| `resources` | no | `ResourceRequirements(memory_mb, writable_storage)`, for deployment planning. |
| `security` | no | `SecurityRequirements(outbound_network, executes_untrusted_code)`. Plugins that execute untrusted code must support interaction level 4. |
| `api_version` | no | The plugin API version the plugin targets. It must equal the platform's `PLUGIN_API_VERSION` (currently 1). |

The registry also refuses a `NetworkHoneypot` that declares a TCP protocol without
overriding `handle_connection`, or a UDP protocol without overriding
`handle_datagram`.

## Settings

The engine validates `settings` against `metadata.settings_model` before it creates
the plugin. The validated model instance is available as `self.context.settings`.

- Use `extra="forbid"` so that typos are reported.
- Give every field a default and bounds.
- Do expensive or I/O-bound validation in a model validator only if it is needed to
  report the problem at `config validate` time. The HTTP plugin does this to load its
  profile.
- For paths, use `honeypot.config.models.ResolvedPath`. Relative paths then resolve
  against the configuration file's directory.

## The context

| Member | Purpose |
|---|---|
| `context.settings` | The validated settings model |
| `context.instance_name` | Name of this instance |
| `context.instance` | The full instance configuration (listen entries, limits) |
| `context.sensor_id` | The sensor id |
| `context.canaries` | The registry of [canary tokens](canary-tokens.md). `issue(Canary(...))` registers a made-up credential before the plugin hands it out, and `issued(value)` finds one that any plugin issued. |
| `context.logger` | Logger named `honeypot.plugin.<instance>` |
| `context.listen_addresses(protocol)` | Configured addresses for a protocol, or loopback on the default port |
| `context.tcp_listener(...)`, `context.udp_listener(...)` | Create listeners with the instance's limits. `NetworkHoneypot` calls these for you. |

The context deliberately does not expose the event pipeline, storage or other
plugins.

## NetworkHoneypot hooks

| Hook | When it runs | Notes |
|---|---|---|
| `prepare()` | Before listeners start | Load data files here. Use `asyncio.to_thread` for blocking I/O. Raising aborts this plugin's startup. |
| `interaction_level` | After `prepare()` | Must be one of the declared levels. It may depend on the settings, as with HTTP profiles. |
| `handle_connection(connection, session)` | For each TCP connection | Runs inside the session timeout. |
| `handle_datagram(data, session, reply)` | For each UDP datagram | `reply(bytes)` returns `False` when the reply exceeds the amplification limit and was not sent. |

`TCPConnection` provides `read(max_bytes)`, which returns `b""` at end of input,
`write(data)`, `at_eof`, `tls`, `bytes_received` and `bytes_sent`.

## Handing over files

When a client sends a file, pass its content with the event:

```python
session.emit(
    EventType.FILE_UPLOADED,
    {"filename": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()},
    content=data,
)
```

The content does not become part of the event. If the operator enabled [malware
collection](malware-collection.md), it is kept and analysed; otherwise it is ignored. The
call never waits. For content without an event of its own, such as an attachment of a
message, use `session.collect(event, data, filename)` with the event that describes it.

## Choosing event types

Prefer the most specific type:

| Use | For |
|---|---|
| `authentication.attempt` | Any submitted credential, successful or not |
| `authentication.success` | A login the decoy accepts |
| `command.executed` | Commands or protocol verbs |
| `request.received` | Structured application requests |
| `database.query` | Statements and commands sent to a database |
| `client.identified` | Software a client announces about itself |
| `file.uploaded`, `file.downloaded` | File transfers, with the SHA-256 hash |
| `protocol.violation` | Input that breaks the protocol |
| `exploit.attempt` | Matched attack signatures, with evidence |
| `service.enumerated` | Reconnaissance |

`canary.triggered` is emitted by the session when an event contains a canary token, and
`sample.collected` by the malware collection. Do not emit them yourself.

The session and listener emit the session and connection lifecycle events. Do not
emit them yourself.

## Shared building blocks

Plugins in this repository share helpers that third-party plugins may use as well:

| Module | Provides |
|---|---|
| `honeypot.deception.auth` | `CredentialRule` and `is_allowed` for login policies, and `record_login`, which emits `authentication.attempt` and, for an accepted login, `authentication.success`. |
| `honeypot.network.stream` | `StreamBuffer`, which reads framed messages from a connection, and `TLSStream`, which starts TLS on a connection that is already open, as PostgreSQL's `SSLRequest` and MySQL's `SSL` capability do. Limits and timeouts keep applying to the raw connection. |
| `honeypot.deception.web.http.server` | `HTTPServer`, the request loop of the HTTP honeypot. A subclass answers parsed requests in `handle()`; parsing, limits, keep-alive and `request.received` events are done for it. `parse_form` and `parse_basic_credentials` read forms and logins, and `record_uploads` records files. `handle()` may also return a `StreamingResponse`, or a `Takeover` that turns the connection into something else. The Elasticsearch, device web interface and cloud honeypots and the HTTP side of the UPnP honeypot are built on it. |
| `honeypot.deception.database.common` | For decoys that keep data: `SourceStates`, which keeps per-source state for a bounded number of sources, `Quota`, which bounds what one source may add, `record_query` and `record_client`, and `candidate_passwords` and `login_allowed` for protocols that hash passwords on the client. |
| `honeypot.deception.database.keys` | `server_tls_context`, which generates a certificate, or loads one kept in a directory, for a TLS server context, and `server_certificate`, which also returns the certificate chain. |
| `honeypot.deception.cloud` | For cloud decoys: `common` makes up access keys and tokens and issues them as canary tokens, with `DecoySecrets` to fill the placeholders of decoy data, and `containers` has simulated containers on a simulated host and the rules that judge them. |
| `honeypot.deception.ntlm` | The server side of an NTLM login, as used by the SMB and RDP honeypots: `unwrap` finds the NTLM message in a raw or SPNEGO token, `build_challenge` answers a `NEGOTIATE`, and `parse_authenticate` reads the answer, which can be checked against a password and written in hashcat's format. `spnego_response` wraps a reply in SPNEGO. |
| `honeypot.deception.iot.common` | For IoT decoys: `payload_text`, which shows a payload as text or hex, and `downloads_file`, which recognises commands that download a file. |
| `honeypot.deception.ics` | For industrial decoys: `profile` loads device profiles, `process` computes the values and maps them to the memory of a controller for one source address, and `common` has `DeviceSettings`, the settings that choose a profile, and functions that record requests and findings. |
| `honeypot.deception.windows` | `WindowsHostSettings`, the settings that name an imitated Windows host and its version, with `identity()` for NTLM challenges, and `now_filetime` for Windows timestamps. |

## Security requirements for plugins

- Never pass input to a shell, `eval`, `exec`, `pickle`, an unsafe YAML loader, a
  template engine or an XML parser that resolves entities.
- Never open outbound connections or resolve names unless `security.outbound_network`
  is declared and the reason is documented.
- Never write attacker-supplied content to disk. Hand files to the session instead, as
  [described above](#handing-over-files).
- Bound every loop, buffer and parse depth.
- Escape attacker-controlled strings before logging them with `context.logger`. The
  text log formatter escapes control characters, but structured context belongs in
  events.

## Testing a plugin

The test suite includes fixtures and helpers that make plugin tests short. See
`tests/integration/test_engine.py` for a plugin defined inside a test, and
`tests/integration/test_http_honeypot.py` for exercising a real plugin through the
engine over sockets. A plugin should have tests for:

- normal protocol exchanges,
- invalid and malformed input,
- authentication attempts,
- timeouts and limits,
- concurrent connections.
