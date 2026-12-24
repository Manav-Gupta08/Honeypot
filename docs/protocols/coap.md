# CoAP honeypot

The `coap` plugin is an IoT device that speaks CoAP (RFC 7252) over UDP: a small
gateway with sensors, a light, a lock, a configuration and a firmware version that
anyone can read and change. It records requests and uploads, and recognises
discovery, device control, firmware updates, download commands and proxy requests.
Its replies are kept small, so that it is of little use for reflection attacks.

| Property | Value |
|---|---|
| Plugin id | `coap` |
| Protocol | `coap` over UDP, default port 5683 |
| Interaction levels | 2 |
| Outbound network | none |
| Events | `request.received`, `file.uploaded`, `exploit.attempt`, `service.enumerated`, `protocol.violation`, plus the session events |

```yaml
- plugin: coap
  listen:
    - {host: 0.0.0.0, port: 5683}
  limits:
    connection_rate_per_source: 50
    connection_burst_per_source: 100
```

For UDP, the rate limits count datagrams. A client that uploads in blocks sends
one datagram per block, so the default of 10 per second after a burst of 20 drops
some of them and slows large uploads down. Raise the limits as above to receive
them faster. CoAP over DTLS (`coaps`, port 5684) and over TCP are not served.

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `resources` | list | see below | What the device offers, at most 100 resources. Replaces the default list. |
| `max_upload_bytes` | integer | `262144` | Largest body a client may send in blocks (1024 to 16777216). |
| `max_tracked_sources` | integer | `128` | Source addresses whose changes and unfinished uploads are remembered (1 to 10000). The least recently seen one is forgotten first. |

Each resource has:

| Key | Type | Default | Description |
|---|---|---|---|
| `path` | string | required | Path without a leading slash, such as `sensors/temperature`: letters, digits, `.`, `_`, `~` and `-`, at most 200 characters. `.well-known/core` is generated. |
| `payload` | string | required | The value, at most 65536 characters. |
| `content_format` | integer | `0` | Number of the content format: 0 is plain text and 50 is JSON. |
| `resource_type` | string or null | `null` | The `rt` attribute in the resource list. |
| `interface` | string or null | `null` | The `if` attribute in the resource list. |
| `writable` | boolean | `false` | Accept `PUT` and `POST`. |

The default resources:

| Path | Payload | Writable |
|---|---|---|
| `device/info` | `{"model":"SG-200","hw":"1.2","fw":"1.4.7","uptime":1664220}` | no |
| `device/config` | `{"name":"gateway","ssid":"HomeNet","dhcp":true,"ntp":"pool.ntp.org"}` | yes |
| `sensors/temperature` | `21.4` | no |
| `sensors/humidity` | `44` | no |
| `actuators/light` | `on` | yes |
| `actuators/lock` | `locked` | yes |
| `firmware` | `1.4.7` | yes |

## Behaviour

- **Messages.** A confirmable request is answered in the acknowledgement, and a
  non-confirmable one with a non-confirmable response. A retransmission, which
  repeats one of the session's last 16 message ids with the same content, is answered
  again and not recorded again. An empty confirmable message, known as a CoAP
  ping, gets a reset.
- **Discovery.** `GET /.well-known/core` lists the resources in the link format of RFC
  6690. The filters `href`, `rt`, `if` and `ct` are followed, with a `*` at the end
  as a wildcard; other filters are ignored.
- **Reading.** `GET` returns a resource with its content format. A request that
  accepts only another format gets `4.06`.
- **Changing.** `PUT` and `POST` replace the value of a writable resource and get
  `2.04`. The new value is seen by every later session from the same source address
  and by no other source. A body of more than 1024 bytes is accepted and recorded,
  but the resource keeps its old value. Resources cannot be created or deleted.
- **Blocks.** Block-wise transfer (RFC 7959) works in both directions. A source
  address can have one unfinished upload. A block out of order ends it with `4.08`,
  and a body larger than `max_upload_bytes` ends it with `4.13`.
- **Observing.** A request to observe a resource is answered like any other `GET`,
  without the Observe option, which tells the client that no notifications will come.
- **Proxying.** A request with a Proxy-Uri or Proxy-Scheme option gets `5.05`. The
  target is only recorded.

| Answer | When |
|---|---|
| `4.00` | A block option with a reserved value, or a block past the end of the resource |
| `4.02` | A critical option the device does not know, such as OSCORE |
| `4.04` | An unknown path |
| `4.05` | On a known path, a write to a resource that is not writable, or any method but `GET`, `PUT` and `POST` |
| `4.12` | If-None-Match on a write to a writable resource, If-Match with an ETag there, or If-Match on any request but `GET` for a path that does not exist |

## The amplification guard

UDP sources are easily spoofed, and open CoAP devices are known to be abused to
amplify attacks: a request of about 20 bytes for `/.well-known/core` can return
hundreds. Like every UDP listener, the CoAP listener limits the bytes it sends to a
source address and port to `limits.max_response_ratio` times the bytes received from
it (default 3).

A resource that does not fit is sent in blocks of the largest size that does, from
1024 bytes down to 16. A real client then asks for the remaining blocks, and each of
its requests pays for the next one. A spoofed victim asks for nothing, so it receives
one small reply. When even 16 bytes do not fit, nothing is sent, and the request is
tagged `coap:suppressed`. A client that retransmits the request is then usually
answered, as the retransmission raises its budget.

## Events

Each request is recorded as a `request.received` event:

- `method` is `GET`, `POST`, `PUT`, `DELETE`, `FETCH`, `PATCH` or `iPATCH`, or the
  code of an unknown method, such as `0.31`.
- `path` is built from the Uri-Path options, `query` from the Uri-Query options,
  joined with `&`, and `target` from both. A `/` or `%` inside a path segment is
  written as `%2F` or `%25`.
- `host` is the Uri-Host option.
- `headers` lists the other options by name, such as `["Block2", "0/0/64"]`, which is
  the block's number, whether more follow, and its size. Unknown options are named
  `Option-<number>` and shown in hex.
- `body_size`, `body_sha256` and `body_preview` describe the payload of this
  datagram. The preview is text up to 1024 characters, or the first 64 bytes in hex
  if the payload is not valid UTF-8.

The blocks of a transfer that follow the first are not recorded as requests of their
own. A completed upload in blocks, and any body of 1024 bytes or more, is also
recorded as a `file.uploaded` event, with the path as the file name and the size and
SHA-256 of the whole body.

| Rule id | Event | Meaning |
|---|---|---|
| `coap-device-control` | `exploit.attempt`, category `device_control`, confidence medium | Any method but `GET` and `FETCH` on a writable resource, or on a path that known devices act on: LwM2M reboot and factory reset (`3/<n>/4` and `3/<n>/5`), IKEA TRADFRI devices and groups (`15001/...` and `15004/...`) or OCF security resources (`oic/sec/...`). |
| `coap-firmware-update` | `exploit.attempt`, category `firmware_tampering`, confidence high | Such a request to the LwM2M firmware object (`5/<n>`, and its resources 0 to 2), or to a path with a segment named `fw`, `firmware`, `ota`, `fota` or `upgrade`. Reported instead of `coap-device-control`. |
| `coap-download-command` | `exploit.attempt`, category `command_injection`, confidence medium | The path, or the query and body, name `wget`, `curl`, `tftp` or `ftpget` together with a URL or an IPv4 address. |
| `coap-path-traversal` | `exploit.attempt`, category `directory_traversal`, confidence medium | A path segment that is `..` or contains `../`. |
| `coap-resource-discovery` | `service.enumerated`, category `resource_discovery` | `GET` for `/.well-known/core`, `/oic/res` (OCF devices) or `/cit/d` (Shelly devices). |
| `coap-ping` | `service.enumerated`, category `fingerprinting` | An empty confirmable message. |
| `coap-proxy-request` | `service.enumerated`, category `proxy_probe` | A Proxy-Uri or Proxy-Scheme option. The resource is its value. |

Each rule is reported at most once per session, except `coap-proxy-request`, which is
reported for every request. A session holds the datagrams from one source address
and port.

Protocol violations have these reasons:

| Reason | Meaning |
|---|---|
| `coap_malformed` | A datagram that is not a CoAP message, or one with a broken block option. A confirmable message that cannot be read gets a reset. |
| `coap_unexpected_message` | A response, an acknowledgement or reset with a code, or a reserved code. It may be a reflection off a real device, so it gets no answer. |

`raw_preview` holds at most 64 bytes, in hex.

## Client compatibility

The aiocoap client lists, reads and changes resources and uploads in blocks. nmap
reports the port as `coap`, and its `coap-resources` script lists every resource.

## Safety

- Nothing is sent anywhere but in answer to the datagram's source, within the byte
  budget. Notifications are never sent, and proxy targets are never contacted.
- The state of a source address is one value of at most 1024 bytes for each writable
  resource and one unfinished upload of at most `max_upload_bytes`, for at most
  `max_tracked_sources` addresses. An upload is hashed, handed to the [malware
  collection](../malware-collection.md) if it is enabled, and discarded.
