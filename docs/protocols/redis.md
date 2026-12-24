# Redis honeypot

The `redis` plugin is a Redis 5.0 server without a password, the kind that bots scan
for to plant SSH keys, cron jobs and web shells, or to load a malicious module through
replication. It keeps strings, lists, hashes and sets in memory, records every command,
and recognises those attacks. Nothing is run or sent anywhere, and the files it is asked to
write do not exist outside its answers.

| Property | Value |
|---|---|
| Plugin id | `redis` |
| Protocol | `redis` over TCP, default port 6379 |
| Interaction levels | 2 (simulated application state) |
| Outbound network | none: replication and `MIGRATE` connect to nothing |
| Events | `database.query`, `file.uploaded`, `authentication.attempt`, `authentication.success`, `exploit.attempt`, `service.enumerated`, `protocol.violation`, plus the session and connection events |

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `version` | string | `5.0.7` | Version reported by `INFO`. |
| `os` | string | `Linux 5.4.0-169-generic x86_64` | Operating system reported by `INFO`. |
| `uptime_days` | number | `23.0` | How long the server appears to have been running when the honeypot starts (0 to 3650). |
| `keys` | mapping | a few sessions and settings | String keys of database 0 that every source address starts with. At most 1000 keys and 1 MiB in total. |
| `credentials` | list of rules | none | Which passwords `AUTH` accepts. Without rules, no password is set. See [credential rules](ssh.md#credential-rules). |
| `failure_delay_seconds` | number | `0.0` | Pause before a refused login is answered (0 to 10). |
| `max_arguments` | integer | `1024` | Most arguments in one command (1 to 1048576). A longer command is a protocol error. |
| `max_bulk_bytes` | integer | `524288` | Largest argument accepted (up to 64 MiB). A larger one is a protocol error. |
| `storage_quota_bytes` | integer | `262144` | Most bytes of data one source address may add (up to 64 MiB). |
| `max_tracked_sources` | integer | `128` | Source addresses whose changes are remembered (1 to 10000). |

## Behaviour

- **Data per source address.** Each source address starts with its own copy of the
  configured keys and sees its own changes on later connections, so what one
  attacker writes, deletes or ransoms is never seen by another. Writes beyond
  `storage_quota_bytes` are refused with Redis's out-of-memory error. When more than
  `max_tracked_sources` sources are tracked, the least recently seen one is forgotten.
- **Requests.** Commands are read in RESP multibulk form, as clients send them, or
  as inline text lines, as `redis-cli` users and `nc` send them, with Redis's quoting
  rules. Malformed requests get Redis's protocol error and close the connection,
  recorded as a `protocol.violation` with reason `redis_protocol_error`. A
  connection closed in the middle of a request is reason `incomplete_request`.
- **Cross-protocol requests.** A request starting with `POST` or `Host:`, as an HTTP
  request smuggled to Redis does, closes the connection as Redis does, and is
  recorded with reason `http_request`.
- **Commands.** Supported, with Redis's replies and error messages:
  - keys: `DEL`, `UNLINK`, `EXISTS`, `TOUCH`, `TYPE`, `KEYS`, `SCAN`, `RANDOMKEY`,
    `RENAME`, `RENAMENX`, `MOVE`, the `EXPIRE` and `TTL` families, `PERSIST`,
  - strings: `GET`, `SET` with its options, `SETNX`, `SETEX`, `PSETEX`, `GETSET`,
    `MGET`, `MSET`, `MSETNX`, `APPEND`, `STRLEN`, `GETRANGE`, `INCR`, `DECR`,
    `INCRBY`, `DECRBY`,
  - lists, hashes and sets: `LPUSH`, `RPUSH`, `LPOP`, `RPOP`, `LLEN`, `LRANGE`,
    `LINDEX`, the `H` commands and `SADD`, `SREM`, `SMEMBERS`, `SISMEMBER`, `SCARD`,
  - connection and databases: `PING`, `ECHO`, `SELECT` (16 databases), `SWAPDB`,
    `DBSIZE`, `FLUSHDB`, `FLUSHALL`, `CLIENT`, `AUTH`, `QUIT`,
  - transactions: `MULTI`, `EXEC`, `DISCARD`, `WATCH`, `UNWATCH`,
  - server: `INFO`, `CONFIG`, `SAVE`, `BGSAVE`, `BGREWRITEAOF`, `LASTSAVE`, `TIME`,
    `ROLE`, `SLAVEOF`, `REPLICAOF`, `SYNC`, `PSYNC`, `MODULE`, `DEBUG`, `SLOWLOG`,
    `MONITOR`, `MIGRATE`, `COMMAND`, `SHUTDOWN`, `LOLWUT`,
  - scripting and messaging: `EVAL`, `EVALSHA`, `SCRIPT`, `PUBLISH` and the
    subscribe commands.

  Other commands get Redis's `unknown command` error.
- **Nothing runs.** `SAVE` and `BGSAVE` write nothing. `SLAVEOF` and `REPLICAOF`
  only change what `ROLE` and `INFO` report. `MODULE LOAD` fails as a missing file
  does. Lua scripts are kept for `EVALSHA` but never run: a script returns nil,
  unless it reaches for a global that Redis's sandbox hides, which gets the error
  Redis gives. `CONFIG SET` changes the source's own configuration, which `CONFIG GET`
  and `INFO` then report.
- **Logins.** Without credential rules, `AUTH` is refused because no password is set,
  as on an open server. With rules, every command but `AUTH` and `QUIT` needs a login
  first (`NOAUTH`). `AUTH` sends only a password, which the rules match as the user
  `default`. Each `AUTH` is recorded as `authentication.attempt` with method
  `password`.
- **Recording.** Every command is recorded as a `database.query` event: `statement`
  is the command line, quoted so that `redis-cli` would accept it back, `operation`
  is the command name and `database` the selected database number. Tags tell what
  the command did, such as `database:write` or `database:configuration`.
- **Dump files.** When `SAVE` or `BGSAVE` would write to a location the client changed, the
  values with several lines are recorded as one `file.uploaded` event tagged
  `database:file-access`, with the path of the dump. That is the cron job, SSH key or web
  shell the attacker wants to plant. The [malware collection](../malware-collection.md)
  keeps its content if it is enabled.

### Detection rules

| Rule | Category | Recognises |
|---|---|---|
| `redis-config-dir` | `file_write` | `CONFIG SET dir`, with high confidence for directories such as `/root/.ssh`, cron spools and web roots |
| `redis-config-dbfilename` | `file_write` | `CONFIG SET dbfilename`, with high confidence for names such as `authorized_keys` or `.php` files |
| `redis-file-write` | `file_write` | `SAVE` or `BGSAVE` after the dump location was changed; the evidence holds the values that would be written |
| `redis-config-protection` | `configuration_tampering` | Turning off `protected-mode` or the read-only replica setting |
| `redis-rogue-replication` | `code_execution` | `SLAVEOF` or `REPLICAOF` naming a server, the first step of loading a module from a rogue master |
| `redis-module-load` | `code_execution` | `MODULE LOAD` |
| `redis-lua-sandbox-escape` | `code_execution` | Lua scripts that reach for the globals of the sandbox escape known as CVE-2022-0543 |
| `redis-migrate` | `data_exfiltration` | `MIGRATE` of keys to another server |
| `database-ransom-note` | `ransom_note` | Written values that demand payment for deleted data |

Enumeration is reported as `service.enumerated` with rules `redis-server-information`
(`INFO`), `redis-config-enumeration` (`CONFIG GET`) and `redis-key-enumeration`
(`KEYS`, `SCAN`).

## Limitations

- Sorted sets, streams, bitmaps, HyperLogLogs and geospatial commands are not
  implemented and get the `unknown command` error.
- `SUBSCRIBE` and `MONITOR` deliver no messages, because no other client publishes.
- Redis 6 access control lists (`ACL`, `AUTH` with a username) are not implemented,
  as on Redis 5.

## Deployment

Bots look for Redis on its standard port, 6379. Publish it as it is; the container
image listens on it directly.
