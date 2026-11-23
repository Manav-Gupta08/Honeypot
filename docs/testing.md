# Testing

All tests run in local, controlled environments. They bind only to `127.0.0.1` and
never contact external hosts.

```console
$ uv run pytest                    # everything
$ uv run pytest tests/unit -q      # one suite
$ uv run pytest -k wordpress       # by name
```

pytest is configured to treat warnings as errors, so resource leaks and deprecations
fail the build.

## Suites

### Unit tests (`tests/unit`)

Pure logic, without sockets:

- configuration validation and loading, including duplicate keys, path resolution and
  limit consistency,
- event schema validation, truncation and address normalisation,
- the pipeline: batching, de-duplication, retries, drops, shutdown draining,
- session lifecycle,
- admission control and token buckets,
- plugin registry validation and dependency ordering,
- SQLite storage, migrations and read-only access,
- health status files,
- web attack detection (positive and negative cases for each rule family), form,
  multipart and XML-RPC parsing,
- profile loading, escaping and route matching,
- HTTP helpers such as path normalisation and keep-alive negotiation,
- that the shipped configuration files are valid.

### Integration tests (`tests/integration`)

Real sockets on loopback:

- **TCP listener:** lifecycle events, idle and session timeouts, byte limits, handler
  failures, per-source limits, shutdown, port conflicts and TLS.
- **UDP listener:** flows, idle expiry, amplification limiting, rate limiting and
  handler failures.
- **Engine:** event delivery, failure isolation, skipped dependents, status file.
- **HTTP honeypot:**
  - profile responses, `HEAD`, keep-alive, pipelining, HTTP/1.0,
  - malformed and incomplete requests, header and body limits, `100-continue`,
  - login capture for forms, multipart forms, XML-RPC and Basic authentication,
  - exploit and reconnaissance detection, path traversal handling,
  - uploads, HTTPS.
- **Command line:** every command, its output and its exit codes.

### Security tests (`tests/security`)

- **ReDoS:** every regular expression the detection code uses is run against long
  adversarial inputs built from fragments of the pattern itself. Each search must
  finish within a time budget, and detection over a maximal request must stay fast.
- **Output escaping:** terminal escape sequences, line breaks, Unicode line
  separators and bidirectional overrides in attacker input must not reach the
  console, text logs, JSON Lines or command output unescaped.
- **No outbound activity:** requests carrying SSRF, RFI, proxy and JNDI payloads must
  cause no name resolution and no outbound connection.

### End-to-end tests (`tests/end_to_end`)

These run `python -m honeypot run` as a separate process with a real configuration:

1. wait until `honeypot health` reports healthy,
2. send a WordPress login and a reconnaissance request,
3. stop the process with SIGTERM and check that it exits cleanly,
4. check the results through the JSON Lines file and the `sessions` and `events`
   commands.

## Writing tests

- Use the fixtures in `tests/conftest.py` (`recorder`, `sessions`, `tcp_service`,
  `udp_service`) and the helpers in `tests/helpers.py`:
  - `RecordingSink`,
  - `exchange` to send bytes and read the reply,
  - `wait_for` to poll a condition,
  - `make_event`.
- Use port `0` and read the bound port from the listener, so that tests never
  collide.
- Stop the engine before inspecting a `RecordingSink`. Stopping drains the pipeline,
  so every event has been delivered.
- Add a regression test with every bug fix.

## Not yet covered

Performance tests (concurrent connection load, event throughput, memory use under
attack) are planned. See the [roadmap](roadmap.md).
