# MySQL honeypot

The `mysql` plugin is a MySQL 5.7 server. It speaks the MySQL client/server protocol,
including TLS and prepared statements, and answers SQL from decoy tables in memory. It
records every login and statement and recognises the usual attacks on exposed
servers: file reads and writes through the database, user-defined functions that run
commands, backdoor accounts and ransom notes. Nothing touches the host.

| Property | Value |
|---|---|
| Plugin id | `mysql` |
| Protocol | `mysql` over TCP, default port 3306 |
| Interaction levels | 2 (simulated application state) |
| Outbound network | none |
| Events | `database.query`, `file.uploaded`, `authentication.attempt`, `authentication.success`, `client.identified`, `exploit.attempt`, `service.enumerated`, `protocol.violation`, plus the session and connection events |

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `version` | string | `5.7.44` | Version in the greeting and in `VERSION()`, optionally with a suffix such as `-log`. Must be a 5.7 version. |
| `version_comment` | string | `MySQL Community Server (GPL)` | Value of `@@version_comment`. |
| `hostname` | string | `db01` | Value of `@@hostname`. |
| `uptime_days` | number | `29.0` | How long the server appears to have been running when the honeypot starts (0 to 3650). |
| `credentials` | list of rules | `root` with any password but an empty one | Which logins succeed. See [credential rules](ssh.md#credential-rules). |
| `auth_plugin` | string | `mysql_native_password` | How clients log in: `mysql_native_password` or `mysql_clear_password`. See [logins](#logins). |
| `failure_delay_seconds` | number | `0.0` | Pause before a refused login is answered (0 to 10). |
| `tls` | boolean | `true` | Offer TLS, as a server with a certificate does. |
| `key_directory` | path | none | Where the certificate and its keys are kept. Without it, new ones are made at every start. |
| `databases` | mapping | a `shop` database | Decoy tables by database. See [decoy tables](#decoy-tables). |
| `max_packet_bytes` | integer | `1048576` | Largest packet accepted (4096 to 16777215). A larger one closes the connection. |
| `storage_quota_bytes` | integer | `262144` | Most bytes of data one source address may add (up to 64 MiB). |
| `max_tracked_sources` | integer | `128` | Source addresses whose changes are remembered (1 to 10000). |

### Decoy tables

Each table is configured as its column definitions, written the way `CREATE TABLE`
writes them, and its rows:

```yaml
settings:
  databases:
    crm:
      contacts:
        columns:
          id: int(11) NOT NULL AUTO_INCREMENT PRIMARY KEY
          email: varchar(255) NOT NULL
        rows:
          - [1, alice@example.com]
```

The definitions are parsed with the MySQL dialect when the configuration is
validated, so an invalid seed is reported before the honeypot starts. The system
databases `information_schema`, `mysql`, `performance_schema` and `sys` cannot be
configured. By default, a `shop` database holds `customers`, `orders` and `users`
tables.

## Behaviour

- **Data per source address.** Each source address starts with its own copy of the
  decoy tables, accounts and files, and sees its own changes on later connections,
  so what one attacker drops is still there for the next. Writes beyond
  `storage_quota_bytes` fail as a full disk does. When more than
  `max_tracked_sources` sources are tracked, the least recently seen one is
  forgotten.
- **Handshake and TLS.** The server greets with the configured version and a random
  scramble. With `tls`, clients can switch to TLS before logging in. The connection
  attributes clients send, such as the driver name and version, are recorded as
  `client.identified`.
- **Commands.** `COM_QUERY` (with several statements per query when the client asks
  for it), `COM_INIT_DB`, `COM_PING`, `COM_FIELD_LIST`, `COM_STATISTICS`,
  `COM_PROCESS_INFO`, `COM_CHANGE_USER`, `COM_RESET_CONNECTION`, `COM_DEBUG`,
  `COM_SHUTDOWN` and the prepared statement commands. Values bound to a prepared
  statement are recorded after its text as `-- parameters: [...]`. Other commands
  are refused with `Unknown command` and recorded as a `protocol.violation` of reason
  `mysql_unsupported_command`.
- **SQL.** Queries run against the decoy tables: `SELECT` with joins, subqueries,
  `GROUP BY`, `HAVING`, `ORDER BY`, `LIMIT`, `UNION` and the common functions;
  `INSERT`, `REPLACE`, `UPDATE` and `DELETE`; `CREATE`, `DROP` and `TRUNCATE` of
  databases and tables; `USE`, `SET`, `DESCRIBE` and the `SHOW` statements. The
  `information_schema` and `mysql` tables that clients and tools query describe the
  decoy data and accounts, and system variables report a plausible server. Errors
  have MySQL's codes, SQLSTATEs and messages.
- **Files.** `secure_file_priv` is `/var/lib/mysql-files/`. `SELECT ... INTO OUTFILE`
  and `INTO DUMPFILE`, `LOAD DATA INFILE` and `LOAD_FILE()` work only inside it, on
  files that exist only in the source's own copy of the server. Elsewhere they fail
  as MySQL does: `INTO OUTFILE` and `LOAD DATA` with error 1290, `LOAD_FILE()` with
  `NULL`. `LOAD DATA LOCAL` is refused.
- **Native code.** `CREATE FUNCTION ... SONAME` and `INSTALL PLUGIN` fail as a missing
  shared library does, so user-defined functions such as `sys_exec` never exist.
- **Accounts.** `CREATE USER`, `GRANT`, `SET PASSWORD` and the other account
  statements change the source's own accounts, which `mysql.user` then lists.
  Accounts created this way can log in with their password.
- **`SLEEP()`** delays the reply by the time asked for, at most 10 seconds per
  statement, so time-based injection probes see the delay they expect.
- **Protocol errors.** Malformed packets close the connection with a
  `protocol.violation` of reason `mysql_protocol_error`, a failed TLS handshake is
  reason `tls_handshake_failed`, and a connection closed in the middle of a packet is
  reason `incomplete_request`. A client speaking another protocol, such as HTTP, is
  told its packets are out of order, as MySQL does.
- **Recording.** Every statement is recorded as a `database.query` event with the
  statement, its `operation` (such as `SELECT` or `CREATE USER`), the current
  `database` and, for a failed statement, the `error`. Tags tell what it did, such as
  `database:write` or `database:file-access`.
- **Written files.** What `INTO OUTFILE` and `INTO DUMPFILE` write is recorded as a
  `file.uploaded` event tagged `database:file-access`, with path, size and hash, also when
  the server refuses to write there. This is how attackers place libraries with functions of
  their own. The [malware collection](../malware-collection.md) keeps the content if it is
  enabled.

### Logins

Every login is recorded as `authentication.attempt` with the authentication plugin
as `method` and the requested database as `target`.

- With `mysql_native_password`, the client sends a hash of the password mixed with
  the scramble. The decoy checks it against the passwords of the credential rules
  for that user, common passwords and the username. A match is recorded as the
  password; otherwise `password` is null and only a rule accepting any password can
  let the login in. See [database logins](../events.md#database-logins).
- With `mysql_clear_password`, clients are asked to send the password as it is, so
  every password is recorded. Clients only do so when this plugin is enabled on
  their side, and refuse otherwise.
- An empty password is recorded as an empty string.

### Detection rules

| Rule | Category | Recognises |
|---|---|---|
| `mysql-file-read` | `file_read` | `LOAD_FILE()` and `LOAD DATA INFILE` |
| `mysql-file-write` | `file_write` | `INTO OUTFILE`, `INTO DUMPFILE`, and changes of `general_log_file` or `slow_query_log_file`, used to write web shells |
| `mysql-command-execution` | `code_execution` | Calls of `sys_exec`, `sys_eval` and similar user-defined functions |
| `mysql-user-defined-function` | `code_execution` | `CREATE FUNCTION ... SONAME` and `INSTALL PLUGIN` |
| `mysql-procedural-code` | `code_execution` | Routines whose body reaches the operating system or file system |
| `mysql-account-change` | `persistence` | Account creation, password and privilege changes, and writes to `mysql.user` |
| `mysql-configuration-change` | `configuration_tampering` | `SET GLOBAL` |
| `database-ransom-note` | `ransom_note` | Written values that demand payment for deleted data |

Enumeration is reported as `service.enumerated` with rules
`mysql-schema-enumeration` (`SHOW DATABASES`, `SHOW TABLES`, `DESCRIBE`,
`information_schema`), `mysql-user-enumeration` (`mysql.user`, `SHOW GRANTS`) and
`mysql-server-information` (`VERSION()`, `@@version`, `SHOW VARIABLES` and similar).

## Limitations

- Stored procedures, functions written in SQL, triggers and events are accepted but
  not kept: they never run, and calling one reports that it does not exist. Window functions and common table expressions are refused, as on
  MySQL 5.7.
- `ROLLBACK` ends a transaction without undoing its changes.
- `caching_sha2_password` and `sha256_password` are not offered, as on MySQL 5.7.
- Replication never starts: `CHANGE MASTER TO` and `START SLAVE` are accepted but
  connect to nothing, and binary log dumps are refused.

## Deployment

Publish port 3306 as it is. Set `key_directory` to a persistent directory so the
certificate stays the same across restarts: a certificate that changes at every
start is a fingerprint.
