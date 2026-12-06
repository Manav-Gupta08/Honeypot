# Elasticsearch honeypot

The `elasticsearch` plugin is an Elasticsearch 7.17 node without security, the kind
that bots enumerate for data, wipe and ransom, or attack through scripts and the
snapshot API. It serves the REST API over HTTP from in-memory indices, records every
request, and recognises those attacks. Scripts never run and snapshots write nothing.

| Property | Value |
|---|---|
| Plugin id | `elasticsearch` |
| Protocol | `elasticsearch` (HTTP/1.1) over TCP, default port 9200 |
| Interaction levels | 2 (simulated application state) |
| Outbound network | none |
| Events | `request.received`, `database.query`, `authentication.attempt`, `authentication.success`, `exploit.attempt`, `service.enumerated`, `protocol.violation`, plus the session and connection events |

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `version` | string | `7.17.15` | Version reported at `/` and by the node APIs. Must be a 7.x version. |
| `build_hash` | string | a commit hash | Build commit reported at `/`. |
| `build_age_days` | number | `420.0` | How long before the honeypot started the build appears to have been made (0 to 3650). |
| `cluster_name` | string | `elasticsearch` | Name of the cluster. |
| `node_name` | string | `es01` | Name of the single node. |
| `lucene_version` | string | `8.11.1` | Lucene version reported at `/`. |
| `publish_address` | IPv4 address | `10.0.2.15` | Address the node reports. |
| `uptime_days` | number | `37.0` | How long the node appears to have been running when the honeypot starts (0 to 3650). |
| `indices` | mapping | `customers` and `app-logs` | Decoy documents by index. Mappings are inferred from them. |
| `credentials` | list of rules | none | Any rule that allows a login turns security on. See [security](#security). |
| `failure_delay_seconds` | number | `0.0` | Pause before a refused login is answered (0 to 10). |
| `max_header_bytes` | integer | `16384` | Largest request head (1024 to 262144). |
| `max_body_bytes` | integer | `1048576` | Largest request body read (up to 16 MiB). |
| `body_preview_bytes` | integer | `2048` | Body bytes kept in `request.received` events (up to 16384). |
| `max_requests_per_connection` | integer | `100` | Requests served on one keep-alive connection (1 to 10000). |
| `keep_alive` | boolean | `true` | Keep connections open between requests. |
| `storage_quota_bytes` | integer | `262144` | Most bytes of data one source address may add (up to 64 MiB). |
| `max_tracked_sources` | integer | `128` | Source addresses whose changes are remembered (1 to 10000). |

## Behaviour

- **Data per source address.** Each source address starts with its own copy of the
  configured indices and sees its own changes on later connections. Writes beyond
  `storage_quota_bytes` fail with the `cluster_block_exception` Elasticsearch gives
  when its disk is full. When more than `max_tracked_sources` sources are tracked,
  the least recently seen one is forgotten.
- **HTTP.** Requests are parsed by the same HTTP/1.1 server as the
  [HTTP honeypot](http.md), with its limits, keep-alive and `request.received`
  events, including its web attack detection rules. Responses carry Elasticsearch's
  headers, JSON bodies and error objects, and honour `?pretty`.
- **API.** Supported:
  - `GET /`, the cluster, node, licence and X-Pack information APIs, `_cluster/health`,
    `_cluster/state`, `_cluster/stats` and `_cluster/settings` (read and update),
    `_nodes`,
  - `_cat` APIs, including `indices`, `health`, `nodes`, `master`, `count`, `shards`
    and `allocation`, as text tables,
  - index management: create, get and delete indices, `_mapping`, `_settings`,
    `_alias`, `_stats`, `_refresh`, `_flush`,
  - documents: index, create, get, `_source`, update (partial documents and upserts),
    delete, `_bulk`, `_delete_by_query` and `_update_by_query`,
  - search: `_search` and `_count` on indices, patterns, aliases and `_all`, with
    `q=` query strings, the request body query DSL, `_source` filtering, sorting,
    paging and scrolling, and `terms`, `avg`, `sum`, `min`, `max`, `value_count` and
    `cardinality` aggregations,
  - `_snapshot` repositories, which are refused as an unconfigured `path.repo`
    refuses them,
  - `_security/_authenticate` and empty template, ingest and task listings.

  Other paths get Elasticsearch's `no handler found` error.
- **Dynamic mapping.** New fields get the types Elasticsearch would infer: `long`,
  `float`, `boolean`, `date` for date strings, and `text` with a `keyword` sub-field
  for other strings. A value that does not fit an existing field's type is refused
  with `mapper_parsing_exception`.
- **Nothing runs.** Scripts in queries, updates, sorts and aggregations are recorded
  but never run: a `script` query matches nothing, and a script that reaches for Java
  classes or runtime methods gets the compile error Elasticsearch gives.
- **Recording.** Besides `request.received`, every request is recorded as a
  `database.query` event: `statement` is the method and target followed by the body,
  `operation` is the API name Elasticsearch uses, such as `search` or
  `indices.create`, and `database` the index, if any. Tags tell what the request did,
  such as `database:read` or `database:destruction`.

### Security

Without credential rules that allow a login, security is off, as on the open nodes
that bots look for. HTTP Basic credentials sent anyway are recorded as an
`authentication.attempt` with method `http-basic`, and refused. With such rules,
every request needs HTTP Basic credentials: a request without them gets `401` with a
`WWW-Authenticate` challenge, and credentials are recorded and checked against the
rules. See [credential rules](ssh.md#credential-rules).

### Detection rules

| Rule | Category | Recognises |
|---|---|---|
| `elasticsearch-script` | `code_execution` | Scripts in a request, with high confidence for scripts that reach for Java classes, `Runtime` or process APIs |
| `elasticsearch-snapshot-repository` | `file_write` | Creation of a snapshot repository, used to write files on the server |
| `elasticsearch-snapshot-traversal` | `file_read` | `..` in a snapshot API path, used to read files |
| `elasticsearch-cluster-settings` | `configuration_tampering` | Updates to the cluster settings |
| `database-ransom-note` | `ransom_note` | Indexed or updated documents that demand payment for deleted data |

Enumeration is reported as `service.enumerated` with rules
`elasticsearch-index-enumeration` (listings of indices and their mappings) and
`elasticsearch-cluster-information` (`/`, cluster and node details, the licence and
`_cat` node and health tables).

## Limitations

- Only one node and one shard per index are simulated.
- Relevance scores are not computed: every hit scores `1.0`, or null when the
  results are sorted.
- Query clauses that are not implemented, such as geospatial and nested queries,
  are refused as unknown.
- Ingest pipelines, templates and tasks are always empty.

## Deployment

Bots look for Elasticsearch on its standard port, 9200. Publish it as it is; the
container image listens on it directly.
