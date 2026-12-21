# BACnet honeypot

The `bacnet` plugin is a building automation controller that speaks BACnet/IP over UDP.
It runs a simulated air handling unit whose values anyone can read and change. It
records every request, and recognises searches for devices, writes, restarts and
attempts to silence the device. Its replies are kept small, so that it is of little use
for reflection attacks.

| Property | Value |
|---|---|
| Plugin id | `bacnet` |
| Protocol | `bacnet` over UDP, default port 47808 |
| Interaction levels | 2 |
| Outbound network | none |
| Events | `command.executed`, `authentication.attempt`, `authentication.success`, `exploit.attempt`, `service.enumerated`, `protocol.violation`, plus the session events |

```yaml
- plugin: bacnet
  listen:
    - {host: 0.0.0.0, port: 47808}
  limits:
    connection_rate_per_source: 50
    connection_burst_per_source: 100
```

For UDP, the rate limits count datagrams. Tools that read every value of a device send
many, so the default of 10 per second after a burst of 20 drops some of them. Raise the
limits as above.

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `device_profile` | string | `air-handling` | Built-in [device profile](../device-profiles.md) with a `bacnet` section. `air-handling` is the only one. |
| `device_profile_path` | path | none | A profile of your own, instead of `device_profile`. |
| `device_id` | integer or null | `null` | Instance number of the device (0 to 4194302), instead of the one in the profile. Change it so that installations cannot be recognised by a common number. |
| `password` | string or null | `null` | Password for restarting and silencing the device, at most 20 characters. If it is null, anyone can. |
| `max_tracked_sources` | integer | `128` | Source addresses whose changes are remembered (1 to 10000). The least recently seen one is forgotten first. |

## The default device

`air-handling` is device 240101, `AHU-1`, which ventilates an office floor.

| Objects | Contents |
|---|---|
| `analog-input` 1 to 5 | Office, supply air and outside temperature, duct pressure, carbon dioxide |
| `analog-output` 1 | Position of the outside air damper |
| `analog-value` 1 and 2 | Setpoints of the office and supply air temperature |
| `binary-input` 1 to 3 | Supply fan runs, exhaust fan runs, filter alarm |
| `binary-output` 1 and 2 | Run the supply fan, run the exhaust fan |
| `binary-value` 1 | Occupied mode |

## Behaviour

| Service | Behaviour |
|---|---|
| Who-Is, Who-Has | Answered with I-Am and I-Have if the device matches. The answer goes to the sender only. |
| ReadProperty, ReadPropertyMultiple | Every property of an object, with array indices and `all`, `required` and `optional`. Device instance 4194303 stands for the device itself. |
| WriteProperty, WritePropertyMultiple | The `present-value` of outputs, setpoints and the occupied mode, with priorities |
| DeviceCommunicationControl | Silences the device, for some minutes if a time is given |
| ReinitializeDevice | Accepts a cold or warm start, and refuses backup and restore |
| TimeSynchronization, UTCTimeSynchronization | Set the device's clock |

- **Writes** go into the priority array of the object, as on a real device: the value
  with the lowest priority number counts, and writing null removes it. [The
  process](../device-profiles.md#the-process) reacts. Changes last for the source
  address.
- **Silence.** After DeviceCommunicationControl with `disable`, the device neither
  answers nor acts on requests from that source address, except this service and
  ReinitializeDevice, until it is enabled again, restarted or the time is over. Requests
  are still recorded.
- **Restart.** A cold or warm start removes every written value.
- **Refusals.** Other confirmed services, such as file access, subscriptions, and
  creating or deleting objects, are rejected as unrecognised. Segmented requests are
  aborted.
- **Networks.** The device is not a router or a broadcast manager (BBMD). Requests to be
  one, such as registering as a foreign device, are refused, and requests for another
  network get no answer.

BACnet Secure Connect, BACnet over Ethernet or MS/TP, and BACnet over IPv6 (Annex U) are
not served. The device does not receive broadcasts unless the operating system delivers
them to its address, so a search has to be sent to it.

## The amplification guard

UDP sources are easily spoofed, and a small request can ask a BACnet device for hundreds
of bytes. Like every UDP listener, the BACnet listener limits the bytes it sends to a
source address and port to `limits.max_response_ratio` times the bytes received from it
(default 3).

An answer that does not fit is replaced by a 9-byte abort with the reason *segmentation
not supported*, the answer of a device that cannot split a long message. Clients then
ask for less at a time, such as the elements of the object list one by one. The device
sends no notifications and no broadcasts.

## Events

Each request is recorded as a `command.executed` event, such as
`READ PROPERTY device,240101 object-list[0]`, `WHO IS 0..4194303` or
`WRITE PROPERTY binary-output,1 present-value = 0 priority=8`. Properties the honeypot
does not know are shown as `property-<number>`, and at most 20 properties are named for
one request.

| Tag | Requests |
|---|---|
| `ics:connect` | Messages for routers and broadcast managers |
| `ics:read` | Reading properties, and other services |
| `ics:write` | Writing properties |
| `ics:identify` | Who-Is and Who-Has |
| `ics:program` | File access |
| `ics:control` | Silencing, restarting and setting the clock |

A password is recorded as an `authentication.attempt` event with the method
`bacnet-password` and an empty username, followed by `authentication.success` if it is
the configured one. BACnet sends it in clear text.

| Rule id | Event | Meaning |
|---|---|---|
| `bacnet-write` | `exploit.attempt`, category `process_control`, confidence medium | A write that the device accepted. The evidence names the points of the process and the values. |
| `bacnet-communication-disable` | `exploit.attempt`, category `denial_of_service`, confidence high | DeviceCommunicationControl with `disable`. |
| `bacnet-reinitialize` | `exploit.attempt`, category `device_control`, confidence high | ReinitializeDevice, for a restart, backup or restore. |
| `bacnet-time-set` | `exploit.attempt`, category `device_control`, confidence medium | Set the clock. |
| `bacnet-file-write` | `exploit.attempt`, category `controller_programming`, confidence medium | AtomicWriteFile, with which programs are loaded. |
| `bacnet-file-read` | `exploit.attempt`, category `data_exfiltration`, confidence medium | AtomicReadFile. |
| `bacnet-broadcast-management` | `exploit.attempt`, category `network_intrusion`, confidence medium | Register as a foreign device, change the broadcast or foreign device table, or distribute a broadcast. |
| `bacnet-who-is` | `service.enumerated`, category `device_enumeration` | Who-Is. |
| `bacnet-object-list` | `service.enumerated`, category `device_enumeration` | Read the object list. |
| `bacnet-identification` | `service.enumerated`, category `device_information` | Read the maker, model, versions, name, location or description of the device, or all of its properties. |
| `bacnet-network` | `service.enumerated`, category `network_enumeration` | Who-Is-Router-To-Network, or reading the broadcast or foreign device table. |

Requests that need the password are reported even if it is wrong. Each
`service.enumerated` rule is reported once per session and the others for every request.
A session holds the datagrams from one source address and port.

| Violation reason | Meaning |
|---|---|
| `bacnet_malformed` | Not a BACnet/IP datagram, or one with wrong lengths |
| `bacnet_unexpected` | An answer, or a request that is cut off. It may be a reflection off a real device, so it gets no answer. |

`raw_preview` holds at most 64 bytes, in hex.

## Client compatibility

The bacpypes3 client finds the device, reads single and multiple properties, and writes
and removes values. nmap's `bacnet-info` script shows the vendor, versions, names,
description and location.

## Safety

- Nothing is connected to real equipment: every value is computed or kept in memory.
- Datagrams go only to the source of the request, within the byte budget. The original
  sender named in a forwarded message is never contacted.
- A source address can change only the priority arrays of the writable objects, and at
  most `max_tracked_sources` addresses are remembered.
