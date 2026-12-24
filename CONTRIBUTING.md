# Contributing

Thank you for your interest in improving Honeypot. This guide explains how to set
up a development environment and what a change needs before it can be merged.

## Ground rules

- **Security first.** Read [SECURITY.md](SECURITY.md). A change must not:
  - execute or evaluate attacker input,
  - add outbound network activity,
  - store uploaded content anywhere but in the quarantine of the malware collection,
  - remove a resource limit.

  Never weaken a security check to make a test pass.
- **No placeholders.** Do not merge empty modules or interfaces without an
  implementation. A protocol is supported only when it implements protocol-aware
  behaviour and passes protocol and integration tests.
- **Keep dependencies minimal.** Every new runtime dependency must be justified in
  the pull request.
- **Report security problems privately**, as described in [SECURITY.md](SECURITY.md),
  not in a public issue.

## Development setup

See [docs/development.md](docs/development.md). In short:

```console
$ uv sync
$ uv run pytest
$ uv run ruff check .
$ uv run ruff format --check .
$ uv run mypy
```

All five must pass. The same checks run in continuous integration on Python 3.11,
3.12 and 3.13.

## Making a change

1. Open an issue first for significant changes, so that the design can be agreed
   before you write code.
2. Create a branch from the default branch.
3. Write tests together with the code. Bug fixes need a test that fails without the
   fix.
4. Update the documentation that describes the behaviour you changed, and add an
   entry to the "Unreleased" section of [CHANGELOG.md](CHANGELOG.md).
5. Keep commits focused, with messages that explain why the change is made.
6. Open a pull request that describes the change, its motivation and how it was
   tested.

## Code style

- Python 3.11 compatible, fully typed. `mypy --strict` must pass.
- Formatting and linting with ruff. Line length 100.
- Names that explain intent. Comments explain *why*, not *what*.
- Never swallow exceptions silently. Log them, record them in an event, or re-raise
  them.
- Treat every byte received from the network as hostile. Bound its size, validate its
  shape, and escape it before display.

## Adding a plugin

Read the [plugin development guide](docs/plugins.md). A new protocol plugin needs:

- metadata with honest interaction levels and security requirements,
- a settings model,
- unit tests for its parsing,
- integration tests over real sockets for valid, invalid and malformed input,
- a protocol guide in `docs/protocols/`.

## Licensing of contributions

By submitting a contribution you confirm that you have the right to do so, and that
it does not include code copied from other projects in violation of their licences.
