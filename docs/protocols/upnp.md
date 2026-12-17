# UPnP honeypot

The `upnp` plugin is a home router with UPnP switched on for everyone. SSDP finds it
over UDP, and an HTTP server describes it as an Internet Gateway Device and takes SOAP
calls that read its state and change its port mappings. It looks like MiniUPnPd, the
daemon many routers use. It records every search and call, and recognises attempts to
turn the router into a proxy, to run commands through it and to abuse event
callbacks. Port mappings exist only in memory: nothing is ever forwarded.

| Property | Value |
|---|---|
| Plugin id | `upnp` |
| Protocols | `ssdp` over UDP, default port 1900; `upnp` (HTTP) over TCP, default port 5000 |
| Interaction levels | 2 |
| Outbound network | none |
| Events | `request.received`, `command.executed`, `exploit.attempt`, `service.enumerated`, `protocol.violation`, plus the session and connection events |

A listen entry without a `protocol` starts both listeners on the same port number, so
give each entry its protocol:

```yaml
- plugin: upnp
  listen:
    - {host: 0.0.0.0, port: 1900, protocol: ssdp}
    - {host: 0.0.0.0, port: 5000, protocol: upnp}
  settings:
    advertised_address: 198.51.100.7
```

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `server` | string | `Linux/3.4.11 UPnP/1.0 MiniUPnPd/1.7` | The `Server` header of SSDP and HTTP responses. |
| `friendly_name` | string | `Home Router` | Name of the router in its description. |
| `manufacturer` | string | `Generic` | Manufacturer in the description. |
| `model_name` | string | `Wireless Router` | Model name and model description. |
| `model_number` | string | `1.0` | Model number in the description. |
| `serial_number` | string | `00000000` | Serial number in the description. |
| `uuid` | UUID or null | `null` | Identity of the router. Null picks a random one at every start; set it to keep the same identity across restarts. |
| `advertised_address` | IPv4 address | `192.168.1.1` | Address in the `LOCATION` of SSDP responses. See [discovery](#discovery). |
| `advertised_port` | integer or null | `null` | Port in the `LOCATION`. Null uses the port of the HTTP listener; set it when another port is published. |
| `external_address` | IPv4 address | `203.0.113.24` | The router's public address, as `GetExternalIPAddress` returns it. |
| `port_mappings` | list | see below | Mappings the router starts with, at most 100. |
| `max_port_mappings` | integer | `64` | Mappings one source address may add (0 to 1000). |
| `max_tracked_sources` | integer | `128` | Source addresses whose mappings are remembered (1 to 10000). The least recently seen one is forgotten first. |
| `max_header_bytes` | integer | `16384` | Largest HTTP request head (1024 to 262144). |
| `max_body_bytes` | integer | `65536` | Largest HTTP request body read (1024 to 1048576). A larger request gets status 413. |
| `body_preview_bytes` | integer | `2048` | Body bytes kept in `request.received` events (up to 16384). |
| `max_requests_per_connection` | integer | `100` | HTTP requests served on one connection (1 to 10000). |
| `keep_alive` | boolean | `true` | Allow several requests on one connection. |

The six text settings hold 1 to 100 printable ASCII characters. Each port mapping has
an `external_port`, a `protocol` (`TCP`, the default, or `UDP`), an `internal_client`
(IPv4 address), an `internal_port` and an optional `description` of at most 100
characters. The default mappings:

| External port | Protocol | Internal client | Internal port | Description |
|---|---|---|---|---|
| 8080 | TCP | 192.168.1.64 | 80 | IP camera |
| 5001 | TCP | 192.168.1.20 | 5001 | NAS |

## Behaviour

### Discovery

An `M-SEARCH` request is answered with one response for each match. The router
matches `ssdp:all`, `upnp:rootdevice`, the names of its three devices (`uuid:...`),
and the types of its devices and services:

- `urn:schemas-upnp-org:device:`: `InternetGatewayDevice:1`, `WANDevice:1` and
  `WANConnectionDevice:1`,
- `urn:schemas-upnp-org:service:`: `Layer3Forwarding:1`, `WANCommonInterfaceConfig:1`
  and `WANIPConnection:1`.

Searches for anything else get no answer, as UPnP asks. `NOTIFY` messages and searches
without a target are recorded and not answered.

The `LOCATION` of each response points to `advertised_address`. By default that is a
private address, which routers that expose UPnP to the internet by mistake often give
away as well. Scanners that know this contact the address they scanned instead.
Set `advertised_address` to the address clients reach the sensor at, so that every
client finds the description.

The honeypot answers searches sent to its own address. It does not join the SSDP
multicast group and does not announce itself, so programs that search their local
network by multicast do not find it.

### Description and control

| Path | Content |
|---|---|
| `/rootDesc.xml` | The device description |
| `/L3F.xml`, `/CmnIfCfg.xml`, `/IPConn.xml` | The descriptions of the three services |
| `/ctl/L3F`, `/ctl/CmnIfCfg`, `/ctl/IPConn` | SOAP control of the services |
| `/evt/L3F`, `/evt/CmnIfCfg`, `/evt/IPConn` | Event subscriptions of the services |

Any other path gets status 404, and a method other than `GET`, `HEAD`, `POST`,
`SUBSCRIBE` and `UNSUBSCRIBE` status 501. A request that cannot be parsed gets
MiniUPnPd's unusual answer, a status line without an HTTP version.

The service `WANIPConnection` answers these actions:

- `AddPortMapping`, `DeletePortMapping`, `GetGenericPortMappingEntry` and
  `GetSpecificPortMappingEntry` work on the list of mappings. Each source address has a
  list of its own, which starts with `port_mappings`. A mapping with a lease disappears
  when the lease ends; leases are at most 7 days.
- `GetExternalIPAddress`, `GetStatusInfo`, `GetConnectionTypeInfo` and
  `GetNATRSIPStatus` describe a connected router. Its uptime is the time since the
  honeypot started plus about 19 days.

`WANCommonInterfaceConfig` reports a cable link and traffic counters that grow with the
uptime, and `Layer3Forwarding` its default connection. Actions that would change the
connection (`SetConnectionType`, `RequestConnection`, `ForceTermination` and
`SetDefaultConnectionService`) are refused.

A failed action gets status 500 with a UPnP error:

| Error | When |
|---|---|
| 401 | An action the service does not have, or a `SOAPAction` header for another service |
| 402 | A missing or invalid argument, including an internal client that is not an IPv4 address |
| 606 | An action that would change the connection |
| 713 | A mapping index past the end of the list |
| 714 | A mapping that does not exist |
| 716 | External port 0 |
| 718 | An external port that is mapped to another client |
| 728 | More than `max_port_mappings` added mappings |

### Event subscriptions

A `SUBSCRIBE` request whose callback leads back to the address that sent it is
accepted with a subscription id, for 30 minutes. A callback to any other host gets
status 412. No event is ever sent, not even to an accepted callback.

## The amplification guard

SSDP is a common vector for reflection attacks, because one search for `ssdp:all`
returns a response for every device and service. Like every UDP listener, the SSDP
listener limits the bytes it sends to a source address and port to
`limits.max_response_ratio` times the bytes received from it (default 3). Responses
are sent until the next one would exceed that. A usual search of about 100 bytes gets
one response. `request.received` events are tagged:

| Tag | Meaning |
|---|---|
| `ssdp:limited` | Some of the responses were left out. |
| `ssdp:suppressed` | No response fitted, so none was sent. |

## Events

Searches and HTTP requests are both recorded as `request.received` events, with the
fields and tool tags described for [the HTTP honeypot](http.md). For SSDP, the method is
usually `M-SEARCH`, the target `*`, and the protocol of the event `ssdp`.

Each SOAP call that can be read is also recorded as a `command.executed` event with
the action and its arguments, such as `DeletePortMapping NewRemoteHost=,
NewExternalPort=4444, NewProtocol=TCP`. Calls are recorded on every path, as exploits
for other routers use other paths.

All the HTTP detection rules apply to both kinds of requests. These rules are added:

| Rule id | Event | Meaning |
|---|---|---|
| `upnp-port-mapping` | `exploit.attempt`, category `device_control`, confidence medium | `AddPortMapping` to a client that is not a public address. |
| `upnp-proxy-mapping` | `exploit.attempt`, category `proxy_abuse`, confidence high | `AddPortMapping` to a public address, which would turn the router into a proxy, as in the UPnProxy attacks. |
| `upnp-command-injection` | `exploit.attempt`, category `command_injection`, confidence high | A SOAP argument with shell syntax, such as a backtick, `;` or `$(`, as sent to routers with CVE-2014-8361. In the mapping's description only backticks and `$(` count. |
| `upnp-callback-ssrf` | `exploit.attempt`, category `server_side_request_forgery`, confidence medium | A `SUBSCRIBE` or `UNSUBSCRIBE` with a callback to another host than its sender (CallStranger, CVE-2020-12695). |
| `ssdp-long-search-target` | `exploit.attempt`, category `buffer_overflow`, confidence high | A search target of more than 180 characters, as in exploits of old libupnp versions (CVE-2012-5958 to CVE-2012-5965). |
| `ssdp-command-injection` | `exploit.attempt`, category `command_injection`, confidence high | A search target with shell syntax. |
| `ssdp-search` | `service.enumerated`, category `service_discovery` | An `M-SEARCH` with a search target, which is the resource. |
| `upnp-description` | `service.enumerated`, category `service_discovery` | The device description was read. |
| `upnp-external-address` | `service.enumerated`, category `network_information` | `GetExternalIPAddress` |
| `upnp-mapping-list` | `service.enumerated`, category `network_information` | `GetGenericPortMappingEntry` or `GetSpecificPortMappingEntry` |

A command in a request may match both one of these rules and an HTTP rule.

Protocol violations have these reasons, besides those of HTTP:

| Reason | Meaning |
|---|---|
| `ssdp_malformed` | A datagram that is not an SSDP request, or is longer than 8192 bytes. |
| `ssdp_unexpected_response` | An SSDP response, which may be a reflection off a real device. It gets no answer. |
| `upnp_malformed_soap` | A request with a `SOAPAction` header whose body is not a SOAP call, or has a document type declaration. |

`raw_preview` holds at most 64 bytes, in hex.

## Client compatibility

miniupnpc, given the address of the description, accepts the router as a connected
gateway, and adds, lists and deletes port mappings. nmap's service detection reports the
HTTP port as `MiniUPnP 1.7`, and its `upnp-info` script shows the server and the
location.

## Safety

- Port mappings are entries in memory. No port is opened and no traffic forwarded.
- Host names in mappings are refused without resolving them. Callbacks are never
  contacted, and SSDP responses go only to the sender, within the byte budget.
- XML with a document type declaration is not parsed, which rules out entity
  expansion.
- A source address can add at most `max_port_mappings` mappings, and at most
  `max_tracked_sources` addresses are remembered.
