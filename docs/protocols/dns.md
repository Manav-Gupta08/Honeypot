# DNS honeypot

The `dns` plugin is an authoritative-only DNS server for the zones in its settings.
It records every query and recognises zone transfer attempts, server
fingerprinting and open resolver probes. It never resolves names elsewhere, so it
cannot be used as an open resolver. A guard keeps its UDP replies from being useful
for reflection attacks.

| Property | Value |
|---|---|
| Plugin id | `dns` |
| Protocol | `dns` over UDP and TCP, default port 5053 for both |
| Interaction levels | 2 (application behaviour) |
| Outbound network | none |
| Events | `query.received`, `service.enumerated`, `protocol.violation`, plus the session and connection events |

Every listen entry starts both a UDP and a TCP listener on the same address and
port, as DNS servers serve both. Events of both carry the protocol name `dns`; their
`transport` field tells them apart.

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `zones` | list | one zone, `example.com` | Zones answered with authority. Queries for any other name are refused. At most 64. |
| `version` | string or null | `9.16.1-Ubuntu` | Answer to `version.bind` and `version.server` (class CH). `null` refuses them. |
| `hostname` | string or null | `null` | Answer to `hostname.bind` and `id.server`. `null` refuses them. |
| `minimal_any` | boolean | `true` | Answer `ANY` with a single record set, as current servers do (RFC 8482). |

Each zone has:

| Key | Type | Default | Description |
|---|---|---|---|
| `origin` | string | required | The zone's name, such as `example.com`. |
| `ttl` | integer | `300` | TTL of records without their own (0 to 604800). |
| `serial` | integer | start time | SOA serial number. Defaults to the time the honeypot started, in seconds. |
| `records` | list | `[]` | At most 1000 records. |

Each record has `name` (default `@`), `type`, `value` and an optional `ttl`. Values
are written as in a zone file:

| Type | Value | Example |
|---|---|---|
| `A` | IPv4 address | `192.0.2.10` |
| `AAAA` | IPv6 address | `2001:db8::10` |
| `CNAME`, `NS`, `PTR` | name | `www`, `@`, `host.example.net.` |
| `MX` | preference and name | `10 mail` |
| `SRV` | priority, weight, port and name | `0 5 5060 sip` |
| `TXT` | text, split into 255-byte strings | `v=spf1 mx -all` |

Names are relative to the zone unless they end with a dot. `@` is the zone itself.
An owner name whose first label is `*` is a wildcard. The SOA record is generated,
with the first `NS` record as primary server and `hostmaster.<zone>` as contact.
Without `NS` records, `ns1.<zone>` is used. Configuration is rejected when:
- a value does not parse,
- an owner name lies outside its zone,
- `NS` records appear below the zone apex (delegation is not supported),
- a `CNAME` shares its name with other records,
- a zone is configured twice.

```yaml
- plugin: dns
  listen: [{host: 0.0.0.0, port: 5053}]
  settings:
    zones:
      - origin: corp.example
        records:
          - {type: NS, value: ns1}
          - {type: A, value: 198.51.100.10}
          - {name: ns1, type: A, value: 198.51.100.53}
          - {name: vpn, type: A, value: 198.51.100.20}
          - {name: "*.dev", type: A, value: 198.51.100.80}
```

## Answers

- **Names in a zone** get authoritative answers (`AA` set). A missing name gets
  `NXDOMAIN`, and a name without the requested type gets an empty answer. Both
  carry the zone's SOA record, whose TTL tells resolvers how long to cache the
  negative answer. CNAME chains are followed across served zones, at most 8 steps.
  Wildcards answer as RFC 4592 describes.
- **Other names** get `REFUSED`. Recursion is never offered (`RA` is never set).
- **Zone transfers** (`AXFR`, `IXFR`) are refused.
- **Other opcodes**, such as `NOTIFY` and `UPDATE`, get `NOTIMP`. Classes other than
  `IN`, `CH` and `ANY` are refused.
- **EDNS.** A query with an OPT record gets one back, advertising a 1232-byte UDP
  payload size. An unknown EDNS version gets `BADVERS`. DNSSEC is not offered, so
  the DO bit is not echoed.
- **Malformed queries** get `FORMERR` when the header is readable and nothing
  otherwise. Each one is recorded as a `protocol.violation` with reason
  `dns_malformed`. Responses sent to the server are dropped with reason
  `dns_unexpected_response`, because they may be reflections.

Names in replies are compressed. Compression ignores case, so answer names may take
the case used in the query, as with BIND.

## UDP size and the amplification guard

A UDP reply fits the client's limit: 512 bytes, or the EDNS size up to 1232 bytes.
A reply that does not fit is truncated: `TC` is set and the records are dropped, so
a real resolver retries over TCP.

UDP sources are easily spoofed. Like every UDP listener, the DNS listener limits the
bytes it sends to a source to `limits.max_response_ratio` times the bytes received
from it (default 3). When a reply would exceed that budget, the truncated reply is
sent instead, if it fits. If even that does not fit, nothing is sent. Queries whose
reply was truncated or suppressed this way are tagged `dns:truncated` or
`dns:suppressed`. Over TCP, which cannot be spoofed, replies are not limited.

## Events

Every query with a readable question produces a `query.received` event:

```json
{
  "name": "www.example.com.",
  "query_type": "A",
  "query_class": "IN",
  "opcode": "QUERY",
  "recursion_desired": true,
  "response_code": "NOERROR",
  "transaction_id": 48879
}
```

Unknown types and classes are written as `TYPE65280` and `CLASS9`. Names are in
presentation format: dots and backslashes inside labels are escaped, and bytes
outside printable ASCII are written as `\DDD`.

Tags on `query.received`:

| Tag | Meaning |
|---|---|
| `dns:any` | The query asked for `ANY`, common in amplification attacks. |
| `dns:zone-transfer` | The query asked for `AXFR` or `IXFR`. |
| `dns:open-resolver` | A recursive query for a name outside the served zones. |
| `dns:fingerprint` | A `version.bind`, `version.server`, `hostname.bind` or `id.server` query. |
| `dns:truncated` | The UDP reply was sent truncated. |
| `dns:suppressed` | No UDP reply was sent because of the amplification guard. |

`service.enumerated` events:

| Rule | Category | When |
|---|---|---|
| `dns-zone-transfer` | `zone_transfer` | `AXFR` or `IXFR` query |
| `dns-open-resolver-probe` | `open_resolver` | Recursion desired for a name outside the served zones |
| `dns-version-query` | `fingerprinting` | `version.bind` or `version.server` |
| `dns-hostname-query` | `fingerprinting` | `hostname.bind` or `id.server` |

## Deployment

Port 53 is often in use on the host: on Ubuntu, `systemd-resolved` listens on
`127.0.0.53:53`, which can stop a container runtime from publishing port 53 on all
addresses. Publish the honeypot on the public address only, or disable the stub
listener (`DNSStubListener=no` in `/etc/systemd/resolved.conf`).
