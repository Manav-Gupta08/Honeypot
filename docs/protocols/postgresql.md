# PostgreSQL honeypot

The `postgresql` plugin is a PostgreSQL 13 server. It speaks the frontend/backend
protocol version 3, including TLS, SCRAM and the extended query protocol, and answers
SQL from decoy tables in memory, with enough of `pg_catalog` for `psql` and the common
drivers. It records every login and statement and recognises the usual attacks on
exposed servers: `COPY ... PROGRAM`, file functions, native and untrusted functions,
`ALTER SYSTEM`, backdoor roles and ransom notes. Programs never run and nothing
touches the host.

| Property | Value |
|---|---|
| Plugin id | `postgresql` |
| Protocol | `postgresql` over TCP, default port 5432 |
| Interaction levels | 2 (simulated application state) |
| Outbound network | none |
| Events | `database.query`, `file.uploaded`, `authentication.attempt`, `authentication.success`, `client.identified`, `exploit.attempt`, `service.enumerated`, `protocol.violation`, plus the session and connection events |

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `server_version` | string | `13.13 (Debian 13.13-1.pgdg110+1)` | Version reported at login, by `SHOW server_version` and by `version()`, with its packaging suffix. The major version must be 10 to 16. |
| `compiler` | string | `gcc (Debian 10.2.1-6) 10.2.1` | Compiler named by `version()`. |
| `server_address` | IPv4 address | `172.17.0.2` | Address reported by `inet_server_addr()`. |
| `hostname` | string | `db01` | Host name in `/etc/hostname`, for clients that read it. |
| `uptime_days` | number | `33.0` | How long the server appears to have been running when the honeypot starts (0 to 3650). |
| `credentials` | list of rules | `postgres` with any password but an empty one | Which logins succeed. See [credential rules](ssh.md#credential-rules). |
| `auth_method` | string | `password` | How clients log in: `password`, `md5` or `scram-sha-256`. See [logins](#logins). |
| `failure_delay_seconds` | number | `0.0` | Pause before a refused login is answered (0 to 10). |
| `tls` | boolean | `true` | Offer TLS, as a server with a certificate does. |
| `key_directory` | path | none | Where the certificate and its key are kept. Without it, new ones are made at every start. |
| `databases` | mapping | a `shop` database | Decoy tables of the `public` schema by database, in the format of the [MySQL decoy tables](mysql.md#decoy-tables). `template0` and `template1` cannot be configured; `postgres` is always there. |
| `max_message_bytes` | integer | `1048576` | Largest message accepted (4096 to 64 MiB). A larger one closes the connection. |
| `storage_quota_bytes` | integer | `262144` | Most bytes of data one source address may add (up to 64 MiB). |
| `max_tracked_sources` | integer | `128` | Source addresses whose changes are remembered (1 to 10000). |

By default, the `shop` database holds `customers`, `orders` and `users` tables with
`serial` keys.

## Behaviour

- **State per source address.** Each source address starts with its own copy of the
  decoy tables, and keeps its own roles, settings changed with `ALTER SYSTEM`,
  written files and large objects. It sees its own changes on later connections, so
  what one attacker drops is still there for the next. Writes beyond
  `storage_quota_bytes` fail as a full disk does. When more than
  `max_tracked_sources` sources are tracked, the least recently seen one is
  forgotten.
- **Startup.** `SSLRequest` is answered with TLS when `tls` is on, `GSSENCRequest`
  is declined, and `CancelRequest` closes the connection. Protocol versions other
  than 3 are refused, and a client asking for a newer minor version or for protocol
  options gets `NegotiateProtocolVersion`. The `application_name` and other startup
  parameters are recorded as `client.identified`.
- **Login refusals.** As PostgreSQL does, a startup packet without a user is refused
  with SQLSTATE `28000`, a replication connection with the `pg_hba.conf` refusal
  before any password is asked, `template0` with `55000` and an unknown database with
  `3D000`.
- **Queries.** Both the simple and the extended query protocol work: `Parse`,
  `Bind`, `Describe`, `Execute` with row limits and suspended portals, `Close` and
  `Sync`, with error recovery up to the next `Sync`. Values bound to a statement are
  recorded after its text as `-- parameters: [...]`. The function call message is
  answered with an error.
- **SQL.** Queries run against the decoy tables: `SELECT` with inner and outer
  joins, subqueries, `GROUP BY`, `ORDER BY`, `LIMIT`, `UNION`, `VALUES`, non-recursive
  `WITH`, arrays, `ANY` and `ALL`, casts and the common functions; `INSERT` with
  `RETURNING`, `UPDATE`, `DELETE` and `TRUNCATE`; `CREATE` and `DROP` of databases,
  schemas and tables; `SET`, `SHOW`, `EXPLAIN` and `PREPARE`. Result columns are
  named as PostgreSQL names them, and errors carry PostgreSQL's SQLSTATEs, messages
  and positions.
- **Catalogs.** `pg_catalog` and `information_schema` describe the decoy data, roles
  and settings, so `psql` describe commands such as `\l`, `\dt`, `\d table`, `\du`,
  `\dn` and `\dx` print what a real server prints.
- **Transactions.** `BEGIN`, `COMMIT`, `ROLLBACK` and savepoints set the transaction
  status the client sees. After an error inside a transaction, statements fail with
  `25P02` until it ends.
- **`COPY`.** `COPY ... TO STDOUT` and `FROM STDIN` transfer data in text and CSV
  formats. `COPY ... FROM` and `TO` a file work on files that exist only in the
  source's own copy of the server.
- **`COPY ... PROGRAM` runs nothing.** The command is answered as a shell on the
  server would answer it: `id`, `whoami`, `hostname`, `uname`, `pwd`, `echo`, `ls`,
  `cat`, `head`, `tail`, `grep`, `base64` and `wc` print what they would print
  there, with pipes, `;`, `&&` and `||`. Download tools such as `curl` and `wget`, and
  interpreters such as `python` and `perl`, are missing, as they are in the server's
  container image, and exit with status 127.
- **Files.** `pg_read_file`, `pg_ls_dir`, `pg_stat_file`, `lo_import` and `lo_export`
  work on the imitated file system, with PostgreSQL's privilege checks: a
  non-superuser needs the `pg_read_server_files` role.
- **Native and untrusted code.** `CREATE FUNCTION` in C fails as a missing library
  does, and untrusted languages such as `plpython3u` are not installed.
  `CREATE EXTENSION` fails for every extension but the installed `plpgsql`, as on a
  server without the contrib package. `DO` blocks are accepted but never run, and
  functions and procedures written in SQL or PL/pgSQL are not kept: calling one
  reports that it does not exist.
- **Roles.** `CREATE ROLE`, `ALTER ROLE` and `GRANT` change the source's own roles,
  which the catalogs then list. Roles created this way can log in with their
  password.
- **`ALTER SYSTEM`** changes the source's own `postgresql.auto.conf`, which
  `pg_read_file` then shows.
- **Protocol errors.** Malformed messages close the connection with a
  `protocol.violation` of reason `postgresql_protocol_error`, a failed TLS handshake
  is reason `tls_handshake_failed`, and a connection closed in the middle of a
  message is reason `incomplete_request`. A connection that starts with anything but
  a startup packet, such as an HTTP request, is closed without a reply and recorded
  as a protocol error.
- **Recording.** Every statement is recorded as a `database.query` event with the
  statement, its `operation` (such as `SELECT` or `COPY`), the current `database`
  and, for a failed statement, the `error` as `ERROR <SQLSTATE>: <message>`. Tags
  tell what it did, such as `database:execution` or `database:file-access`.
- **Written files.** What `COPY ... TO` a file and `lo_export` write is recorded as a
  `file.uploaded` event tagged `database:file-access`, with path, size and hash, also when
  the role lacks the right to write files. The [malware
  collection](../malware-collection.md) keeps the content if it is enabled.

### Logins

Every login is recorded as `authentication.attempt` with the authentication method
as `method` and the database as `target`.

- With `password`, the default, the client sends the password in clear text, so
  every one is recorded.
- With `md5`, the client sends a salted hash. The decoy checks it against the
  passwords of the credential rules for that user, common passwords and the
  username. A match is recorded as the password; otherwise `password` is null and
  only a rule accepting any password can let the login in.
- With `scram-sha-256`, the password is checked against the same candidates.
  Because the server must prove that it knows the password, a login only succeeds
  when one of them matches. See [database logins](../events.md#database-logins).

A role that passes authentication but does not exist yet is created as a superuser,
as on the servers attackers expect to find.

### Detection rules

| Rule | Category | Recognises |
|---|---|---|
| `postgresql-command-execution` | `code_execution` | `COPY ... PROGRAM`, and `ALTER SYSTEM` of settings that run commands, such as `archive_command` |
| `postgresql-file-read` | `file_read` | `pg_read_file`, `pg_ls_dir`, `pg_stat_file`, `lo_import` and `COPY ... FROM` a file |
| `postgresql-file-write` | `file_write` | `lo_export` and `COPY ... TO` a file |
| `postgresql-user-defined-function` | `code_execution` | Functions in C or untrusted languages, and `CREATE EXTENSION` |
| `postgresql-procedural-code` | `code_execution` | Function bodies and `DO` blocks that reach the operating system or file system |
| `postgresql-account-change` | `persistence` | Role creation, password and privilege changes |
| `postgresql-configuration-change` | `configuration_tampering` | `ALTER SYSTEM` |
| `database-ransom-note` | `ransom_note` | Written values that demand payment for deleted data |

Enumeration is reported as `service.enumerated` with rules
`postgresql-schema-enumeration` (`information_schema` and `pg_catalog` tables),
`postgresql-user-enumeration` (`pg_user`, `pg_shadow`, `pg_roles` and similar) and
`postgresql-server-information` (`version()`, `pg_settings` and `SHOW` of server
settings). Settings that drivers read while they connect, such as
`application_name`, are not counted as enumeration.

## Limitations

- Recursive common table expressions, window functions and triggers are not
  implemented, and PL/pgSQL never runs.
- `ROLLBACK` ends a transaction without undoing its changes.
- Logical and physical replication are refused.

## Deployment

Publish port 5432 as it is. Set `key_directory` to a persistent directory so the
certificate stays the same across restarts: a certificate that changes at every
start is a fingerprint.
