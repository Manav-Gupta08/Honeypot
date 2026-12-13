# MQTT honeypot

The `mqtt` plugin is an MQTT broker that looks like Mosquitto, with retained
messages from smart home devices. It speaks MQTT 3.1, 3.1.1 and 5.0. It records every
login, subscription and message, and recognises attempts to take over devices,
install firmware and spread download commands. Messages are never passed from one
client to another, so the broker cannot relay a botnet's commands.

| Property | Value |
|---|---|
| Plugin id | `mqtt` |
| Protocol | `mqtt` over TCP, default port 1883 |
| Interaction levels | 2 |
| Outbound network | none |
| Events | `authentication.attempt`, `authentication.success`, `client.identified`, `command.executed`, `file.uploaded`, `exploit.attempt`, `service.enumerated`, `protocol.violation`, plus the session and connection events |

```yaml
- plugin: mqtt
  listen:
    - {host: 0.0.0.0, port: 1883}
  limits:
    idle_timeout_seconds: 120
  settings:
    allow_anonymous: true
```

MQTT clients send a ping once per keep-alive interval, which is often 60 seconds,
the default `limits.idle_timeout_seconds`. Raise the idle timeout, as above, so that
quiet clients are not disconnected. For MQTT over TLS, usually on port 8883, add a
listen entry with a `tls` certificate (see [configuration](../configuration.md)).

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `credentials` | list of rules | `[{username: "*"}]` | Which logins with a username succeed. See [credential rules](ssh.md#credential-rules). The default accepts every username and password. |
| `allow_anonymous` | boolean | `true` | Accept clients that send no username, as an open broker does. |
| `failure_delay_seconds` | number | `1.0` | Pause before a refused login is answered (0 to 10). |
| `broker_version` | string or null | `mosquitto version 2.0.18` | Answer of `$SYS/broker/version`, 1 to 100 printable ASCII characters. Null leaves out the `$SYS` topics. |
| `retained` | list | see below | The retained messages subscribers receive, at most 1000. Each has a `topic` (1 to 256 characters, without `+`, `#` or a leading `$`) and a text `payload` (at most 65536 characters). Replaces the default list. |
| `max_packet_bytes` | integer | `262144` | Largest packet a client may send (1024 to 16777216). A larger one closes the connection. |
| `max_subscriptions` | integer | `100` | Topic filters one connection may subscribe to (1 to 1000). |
| `max_retained_messages` | integer | `100` | Retained messages one connection may add (0 to 10000). |

The default retained messages are those of a home with a temperature and humidity
sensor, a garage door, a Tasmota smart plug, a Zigbee2MQTT bridge with a door lock,
and Home Assistant:

| Topic | Payload |
|---|---|
| `home/livingroom/temperature` | `21.4` |
| `home/livingroom/humidity` | `44` |
| `home/garage/door` | `closed` |
| `tele/tasmota_5C2F1E/LWT` | `Online` |
| `tele/tasmota_5C2F1E/STATE` | `{"POWER":"ON","Wifi":{"SSId":"HomeNet","RSSI":76}}` |
| `stat/tasmota_5C2F1E/POWER` | `ON` |
| `zigbee2mqtt/bridge/state` | `{"state":"online"}` |
| `zigbee2mqtt/front_door_lock` | `{"state":"LOCK","battery":87}` |
| `homeassistant/status` | `online` |

## Behaviour

- **Connecting.** The first packet must be a `CONNECT` for MQTT 3.1 (`MQIsdp`, level
  3), 3.1.1 (`MQTT`, level 4) or 5.0 (`MQTT`, level 5). Another protocol name or
  level is answered with the return code 1 (unacceptable protocol version) and
  disconnected. The client's version is recorded as a `client.identified` event with
  the software `MQTT <version>` and a `detail` such as `client id "sensor-12"; keep
  alive 60 s; clean session`, which also names the will topic if there is one.
- **Client identifiers.** An MQTT 5 client without an identifier is given one, such
  as `auto-` followed by 32 hexadecimal digits. An MQTT 3.1 or 3.1.1 client without
  one that does not ask for a clean session is refused with return code 2.
- **Wills.** A will message is recorded as a command, `WILL <topic> <payload>`, and
  checked like a published message. It is never published.
- **Logins.** See [logins](#logins). A connection has one login.
- **Subscriptions.** `SUBSCRIBE` is granted the QoS the client asks for. An invalid
  topic filter is refused with code `0x80` (`0x8F` in MQTT 5), and so are new
  filters beyond `max_subscriptions` (`0x97` in MQTT 5). After the `SUBACK`, the
  retained messages that match the filters are sent once each, at QoS 0, with the
  retain flag set. MQTT 5's retain handling option is followed. As MQTT requires,
  filters that start with a wildcard do not match the `$SYS` topics, which only
  `$SYS` filters reach. Shared subscriptions (`$share/<group>/<filter>`) are
  accepted and receive no retained messages.
- **`$SYS` topics.** `$SYS/broker/version` answers `broker_version`, and
  `$SYS/broker/uptime` the time since the honeypot started plus about 19 days, as
  `<seconds> seconds`.
- **Publishing.** A `PUBLISH` is acknowledged as its QoS requires: `PUBACK` for QoS
  1, and `PUBREC`, then `PUBCOMP` after the client's `PUBREL`, for QoS 2. The
  message is then delivered back to the same connection, once, if it matches one of
  the connection's subscriptions that do not have MQTT 5's no-local option. A retained
  message replaces the connection's retained message for its topic, including the
  decoys, and an empty one removes it; at most `max_retained_messages` new topics are
  kept. None of this is seen by any other connection.
- **Other packets.** `UNSUBSCRIBE` is acknowledged, in MQTT 5 with code `0x11` for a
  filter that was not subscribed. `PINGREQ` is answered with `PINGRESP`, and
  `DISCONNECT` ends the connection. The broker allows no topic aliases.
- **Errors.** A malformed packet, or one that is not allowed, is recorded as a
  [protocol violation](#events) and ends the connection. MQTT 5 clients are first
  sent a `DISCONNECT` with the reason code, such as `0x81` (malformed packet), `0x82`
  (protocol error), `0x90` (topic name invalid), `0x94` (topic alias invalid) or
  `0x95` (packet too large). MQTT 3 clients are disconnected without a reason, as
  the protocol has no way to give one.

### Logins

Each `CONNECT` is recorded as an `authentication.attempt` event:

- `method` is `password` when the client sends a username, and `anonymous` when it
  does not.
- `username` is the username, or empty.
- `password` is the password as text, with bytes that are not valid UTF-8 replaced,
  or null when the client sends none.

An anonymous client is accepted when `allow_anonymous` is true. A client with a
username is accepted when the first credential rule that matches its username and
password allows it; a missing password counts as an empty one. An accepted login is
also recorded as an `authentication.success` event. A refused login is answered after
`failure_delay_seconds` with return code 4 (bad username or password) or, for an
anonymous client, 5 (not authorized); in MQTT 5 these are `0x86` and `0x87`. The
connection is then closed.

MQTT 5's enhanced authentication is not supported: a `CONNECT` that names an
authentication method is answered `0x8C` (bad authentication method), recorded as a
protocol violation, and disconnected.

### What is recorded

Every request below is recorded as a `command.executed` event.

| Command | When |
|---|---|
| `SUBSCRIBE <filter>, <filter>, ...` | A subscription, with every filter it names |
| `UNSUBSCRIBE <filter>, ...` | An unsubscription |
| `PUBLISH <topic> <payload>` | A published message |
| `WILL <topic> <payload>` | The will message of a `CONNECT` |

A payload is shown as text up to 1024 characters, followed by ` ... (<n> bytes)` if
it is longer. A payload that is not valid UTF-8 is shown as `<<n> bytes: <hex>>`,
with the first 64 bytes in hex. A message of 1024 bytes or more is also recorded as a
`file.uploaded` event, with the topic as the file name and the payload's size and
SHA-256.

## Events

| Rule id | Event | Meaning |
|---|---|---|
| `mqtt-device-command` | `exploit.attempt`, category `device_control`, confidence medium | A message on a topic that devices take commands from: Tasmota (`cmnd/<device>/<command>`), Shelly (`shellies/.../command`), Zigbee2MQTT (`zigbee2mqtt/<device>/set` and `zigbee2mqtt/bridge/request/...`) or Home Assistant discovery (`homeassistant/<component>/.../config`). |
| `mqtt-firmware-update` | `exploit.attempt`, category `firmware_tampering`, confidence high | A message that asks a device to install firmware: Tasmota's `OtaUrl` and `Upgrade` commands, also inside `Backlog`, Shelly's `update_fw`, or a Zigbee2MQTT OTA update request. |
| `mqtt-download-command` | `exploit.attempt`, category `command_injection`, confidence medium | A message that names `wget`, `curl`, `tftp` or `ftpget` together with a URL or an IPv4 address, as botnets send to devices that run what they receive. |
| `mqtt-subscribe-all` | `service.enumerated`, category `topic_enumeration` | A subscription to every topic: `#`, or `+` levels followed by `#`. The resource is the filter. |
| `mqtt-sys-topics` | `service.enumerated`, category `server_information` | A subscription to the `$SYS` topics, which describe the broker. |

The `exploit.attempt` rules look at published messages and will messages; their
evidence is the topic and the start of the payload. Each rule is reported at most
once per connection, and each enumeration once per filter.

Protocol violations have these reasons:

| Reason | Meaning |
|---|---|
| `mqtt_expected_connect` | The first packet is not a `CONNECT`. `raw_preview` holds what the client sent, which often shows what it really speaks. |
| `mqtt_unsupported_protocol` | A `CONNECT` for another protocol name or version. |
| `mqtt_malformed_packet` | A packet that cannot be read: a length or string that does not fit, invalid UTF-8, an unknown property, wrong fixed header flags or reserved bits. |
| `mqtt_packet_too_large` | A packet longer than `max_packet_bytes`. |
| `mqtt_protocol_error` | A packet that is well formed but not allowed: a topic name with wildcards, a topic alias, or a `SUBSCRIBE` or `UNSUBSCRIBE` without filters. |
| `mqtt_enhanced_authentication` | A `CONNECT` that names an MQTT 5 authentication method. The detail is the method. |
| `mqtt_unexpected_packet` | A packet that clients do not send to brokers, such as a second `CONNECT`, a `CONNACK` or an `AUTH`. |

`raw_preview` holds at most 64 bytes, in hex.

## Client compatibility

The paho-mqtt client connects, subscribes and publishes at every QoS with MQTT 3.1,
3.1.1 and 5.0. nmap's service detection reports the broker as `mosquitto version
2.0.18`, the default `broker_version`, and its `mqtt-subscribe` script lists the decoy
topics. MQTT over WebSockets is not served.

## Safety

- No message is ever delivered to a connection other than the one that sent it, and
  nothing is sent anywhere else. Retained messages that clients publish last only as
  long as their connection.
- Packets are at most `max_packet_bytes`, a packet has at most 64 MQTT 5 properties,
  and each connection may hold at most `max_subscriptions` filters and
  `max_retained_messages` retained messages of its own. Everything a client sends
  also counts towards `limits.max_bytes_per_session`.
