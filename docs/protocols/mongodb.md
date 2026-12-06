# MongoDB honeypot

The `mongodb` plugin is a standalone MongoDB 6.0 server without access control, the
kind that ransom bots empty and leave a payment note in. It speaks the MongoDB wire
protocol, keeps documents in memory, records every command and recognises
server-side JavaScript, backdoor users and ransom notes. Scripts never run.

| Property | Value |
|---|---|
| Plugin id | `mongodb` |
| Protocol | `mongodb` over TCP, default port 27017 |
| Interaction levels | 2 (simulated application state) |
| Outbound network | none |
| Events | `database.query`, `authentication.attempt`, `authentication.success`, `client.identified`, `exploit.attempt`, `service.enumerated`, `protocol.violation`, plus the session and connection events |

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `version` | string | `6.0.13` | Version reported by `buildInfo` and `serverStatus`. |
| `git_version` | string | a commit hash | Build commit reported by `buildInfo`. |
| `hostname` | string | `db01` | Host name reported by `hostInfo`, `serverStatus` and the other server commands. |
| `os_name`, `os_version` | string | `Ubuntu`, `20.04` | Operating system reported by `hostInfo`. |
| `uptime_days` | number | `41.0` | How long the server appears to have been running when the honeypot starts (0 to 3650). |
| `require_auth` | boolean | `false` | Refuse commands until a client logs in, as a server with access control does. |
| `databases` | mapping | a `shop` database | Decoy documents by database and collection. `admin`, `config` and `local` are part of every server and cannot be configured. At most 1 MiB in total. |
| `credentials` | list of rules | none | Users that can log in. See [logins](#logins). |
| `failure_delay_seconds` | number | `0.0` | Pause before a refused login is answered (0 to 10). |
| `max_message_bytes` | integer | `4194304` | Largest message accepted (1024 to 48000000). A larger one closes the connection. |
| `storage_quota_bytes` | integer | `262144` | Most bytes of data one source address may add (up to 64 MiB). |
| `max_tracked_sources` | integer | `128` | Source addresses whose changes are remembered (1 to 10000). |

The default `shop` database holds `customers`, `orders` and `users` collections.

## Behaviour

- **Data per source address.** Each source address starts with its own copy of the
  configured databases and sees its own changes on later connections, so what one
  attacker deletes is still there for the next. Writes beyond `storage_quota_bytes`
  fail with `OutOfDiskSpace`. When more than `max_tracked_sources` sources are
  tracked, the least recently seen one is forgotten.
- **Wire protocol.** Commands arrive as `OP_MSG`, including document sequences, or
  as legacy `OP_QUERY` messages. As on MongoDB 6.0, a legacy query is answered only
  for the handshake commands (`hello`, `isMaster`); anything else gets the
  `UnsupportedOpQueryCommand` error. Other opcodes, including compressed messages,
  close the connection with a `protocol.violation` of reason
  `mongodb_unsupported_opcode`. Malformed messages and invalid BSON are reason
  `mongodb_protocol_error`, and a connection closed in the middle of a message is
  reason `incomplete_request`.
- **Cross-protocol requests.** A connection that starts with an HTTP request gets
  the plain-text answer MongoDB gives to browsers and is recorded with reason
  `http_request`.
- **Clients.** The driver and application metadata sent with the first `hello` is
  recorded as `client.identified`.
- **Commands.** Supported, with MongoDB's replies and error codes:
  - handshake and sessions: `hello`, `isMaster`, `ping`, `whatsmyuri`,
    `connectionStatus`, `endSessions` and the other session commands, `logout`,
  - reading: `find`, `getMore`, `killCursors`, `count`, `distinct`, `aggregate`,
    `explain`, `mapReduce`,
  - writing: `insert`, `update` (with upserts), `delete`, `findAndModify`,
  - collections and databases: `listDatabases`, `listCollections`, `create`, `drop`,
    `dropDatabase`, `renameCollection`, `createIndexes`, `listIndexes`,
    `dropIndexes`, `dbStats`, `collStats`,
  - users: `createUser`, `updateUser`, `grantRolesToUser`, `dropUser`, `usersInfo`,
    `rolesInfo`,
  - server: `buildInfo`, `serverStatus`, `hostInfo`, `getCmdLineOpts`, `getLog`,
    `getParameter`, `setParameter`, `currentOp`, `killOp`, `fsync`, `fsyncUnlock`,
    `shutdown`, `replSetGetStatus`, `replSetGetConfig`, `listCommands`,
    `getFreeMonitoringStatus`.

  Other commands get `CommandNotFound`.
- **Queries and updates.** Filters support the comparison, logical, element, array,
  `$regex` and `$mod` operators. Updates support `$set`, `$unset`, `$inc`, `$mul`,
  `$min`, `$max`, `$rename`, `$setOnInsert`, `$currentDate`, `$push`, `$addToSet`,
  `$pop`, `$pull`, `$pullAll`, replacement documents and update pipelines.
  Aggregation runs `$match`, `$project`, `$addFields`, `$set`, `$unset`, `$group`,
  `$sort`, `$skip`, `$limit`, `$count`, `$unwind` and `$sample`. Other known stages
  pass documents through or return nothing; `$out` and `$merge` write nothing.
- **Nothing runs.** `$where`, `$function`, `$accumulator` and map-reduce functions
  are recorded but never evaluated: a `$where` filter matches no document.
- **Recording.** Every command is recorded as a `database.query` event: `statement`
  is the command in MongoDB shell notation, without driver bookkeeping such as
  `lsid` and `$clusterTime`, `operation` is the command name and `database` the
  database it ran in. Tags tell what the command did, such as `database:read` or
  `database:destruction`. The SASL messages of a login are not recorded as queries.

### Logins

Clients log in with SCRAM-SHA-1 or SCRAM-SHA-256, which prove the password without
sending it. Every login is recorded as `authentication.attempt` with method
`scram-sha-1` or `scram-sha-256` and the authentication database as `target`.

- Users are defined by credential rules with an exact password; a rule with `*` as
  its password cannot define a SCRAM user. A login of such a user is checked against
  the rules' passwords for it, common passwords and the username, so a password
  that is wrong but common is still recorded. The login succeeds when the rules
  allow the password found.
- Users created with `createUser` belong to the source address that created them
  and can log in with the password they were given; `updateUser` changes it and
  `dropUser` removes it.
- A login of an unknown user, or with a password that is not among the ones checked,
  fails with `AuthenticationFailed` and is recorded with a null `password`. See
  [database logins](../events.md#database-logins).

Without `require_auth`, every command works without a login, as on an open server.
With it, only the handshake, session and login commands, `ping`, `whatsmyuri`,
`connectionStatus`, `buildInfo` and `listCommands` work before a login.

### Detection rules

| Rule | Category | Recognises |
|---|---|---|
| `mongodb-server-side-javascript` | `code_execution` | `$where`, `$function`, `$accumulator`, JavaScript code values and map-reduce functions |
| `mongodb-user-created` | `persistence` | `createUser`, `updateUser` and `grantRolesToUser`; the evidence holds the user, roles and password |
| `mongodb-parameter-change` | `configuration_tampering` | `setParameter` |
| `database-ransom-note` | `ransom_note` | Inserted or updated documents that demand payment for deleted data |

Enumeration is reported as `service.enumerated` with rules
`mongodb-database-enumeration` (`listDatabases`), `mongodb-collection-enumeration`
(`listCollections`), `mongodb-user-enumeration` (`usersInfo`, `rolesInfo`) and
`mongodb-server-information` (`buildInfo`, `serverStatus`, `hostInfo`,
`getCmdLineOpts`, `getLog`, `getParameter`, `currentOp` and similar).

## Limitations

- Compressed messages, transactions, change streams, GridFS-specific commands and
  replica set operations other than status queries are not implemented.
- `$lookup`, `$facet`, `$graphLookup` and other advanced aggregation stages pass
  documents through unchanged.
- Text queries match nothing, and geospatial operators are refused as unknown.

## Deployment

Ransom bots look for MongoDB on its standard port, 27017. Publish it as it is; the
container image listens on it directly.
