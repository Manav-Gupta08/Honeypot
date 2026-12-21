# Modbus honeypot

The `modbus` plugin is an industrial controller that speaks Modbus/TCP. It runs a
simulated process whose values anyone can read and change, as Modbus has no logins. It
records every request, and recognises writes, attempts to silence or program the
controller, and scans.

| Property | Value |
|---|---|
| Plugin id | `modbus` |
| Protocol | `modbus` over TCP, default port 5020 |
| Interaction levels | 2 |
| Outbound network | none |
| Events | `command.executed`, `exploit.attempt`, `service.enumerated`, `protocol.violation`, plus the session events |

```yaml
- plugin: modbus
  listen:
    - {host: 0.0.0.0, port: 5020}
  settings:
    device_profile: pump-station
```

The standard port is 502. Publish it with the container runtime or a firewall redirect,
as described in the [deployment guide](../deployment.md).

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `device_profile` | string | `pump-station` | Built-in [device profile](../device-profiles.md) with a `modbus` section: `pump-station`, `water-treatment` or `air-handling`. |
| `device_profile_path` | path | none | A profile of your own, instead of `device_profile`. |
| `max_tracked_sources` | integer | `128` | Source addresses whose changes are remembered (1 to 10000). The least recently seen one is forgotten first. |

## The default device

`pump-station` is a wastewater pump station with two pumps on a Modicon M340. Pump 1
runs and pump 2 is stopped. Addresses count from zero, as on the wire.

| Table | Addresses | Contents |
|---|---|---|
| Coils | 0 to 3 | Run pump 1, run pump 2, open the inlet gate, report alarms |
| Discrete inputs | 0 to 3 | Pump 1 runs, pump 2 runs, mains present, high level alarm |
| Input registers | 0 to 7 | Well level (× 100), inlet flow (× 10), flow of each pump (× 10), motor current of each pump (× 10), pressure (× 100), cabinet temperature (× 10) |
| Holding registers | 0 to 4 | Level setpoint, high and low level limit (× 100), pump speed (× 10), pressure limit (× 100) |

There are 256 coils, discrete inputs and input registers and 512 holding registers. The
rest are zero, and coils and holding registers keep what is written to them.

## Behaviour

| Function | Behaviour |
|---|---|
| 1 to 4, reading | At most 2000 coils or 125 registers |
| 5, 6, 15, 16, 22, 23, writing | Changes the process for the source address |
| 8, diagnostics | Subfunctions 0 (echo), 1 (restart communications), 4 (force listen only mode) and 10 to 15 (counters) |
| 17, report server id | Maker, model and version |
| 43 with type 14, read device identification | Every object the profile has, as a list or one by one |

- **Writes** last for the source address: [the
  process](../device-profiles.md#the-process) it sees reacts, on this connection and on
  later ones.
- **Unit ids.** The device answers to the unit ids of its profile and to 0 and 255. Any
  other gets exception 11, as from a gateway without that device.
- **Listen only mode.** After diagnostics subfunction 4, the device neither answers nor
  acts on requests from that source address until it receives subfunction 1. Requests
  are still recorded.
- **Exceptions.** Unsupported functions get exception 1, addresses outside a table 2,
  and wrong quantities or lengths 3. A profile without `vendor_name` refuses functions
  17 and 43 with exception 1.
- A connection that sends something other than Modbus is closed.

Modbus over TLS, over UDP and over serial lines is not served.

## Events

Each request is recorded as a `command.executed` event with its function, unit id and
arguments, such as `WRITE SINGLE COIL unit=1 address=0 value=0x0000`. Data the honeypot
does not interpret is shown in hex as `data=...`. The event has one of these tags:

| Tag | Requests |
|---|---|
| `ics:read` | Reading, and unsupported functions |
| `ics:write` | Writing |
| `ics:control` | Diagnostics and UMAS |
| `ics:identify` | Device identification |

| Rule id | Event | Meaning |
|---|---|---|
| `modbus-write` | `exploit.attempt`, category `process_control`, confidence medium | A write that the device accepted. The evidence names the points of the process it changed, the address and the values. |
| `modbus-listen-only` | `exploit.attempt`, category `denial_of_service`, confidence high | Force listen only mode, which silences the device. |
| `modbus-restart` | `exploit.attempt`, category `device_control`, confidence medium | Restart communications. |
| `modbus-umas` | `exploit.attempt`, category `controller_programming`, confidence high | Function 90, UMAS, with which Schneider Electric controllers are programmed. The device answers with exception 1. |
| `modbus-identification` | `service.enumerated`, category `device_information` | Function 17, or function 43 with type 14. |
| `modbus-unit-scan` | `service.enumerated`, category `device_enumeration` | Five different unit ids in one session. |
| `modbus-function-scan` | `service.enumerated`, category `device_enumeration` | Five different functions the device does not support. |
| `modbus-address-scan` | `service.enumerated`, category `device_enumeration` | Five requests for different addresses the device does not have. |

Each `service.enumerated` rule is reported once per session and the others for every
request.

| Violation reason | Meaning |
|---|---|
| `modbus_malformed` | Not a Modbus/TCP message, or one with an invalid length |
| `modbus_incomplete` | The connection was closed in the middle of a message |

## Client compatibility

The pymodbus client reads, writes and identifies the device. nmap's `modbus-discover`
script shows its unit id, maker, model and version.

## Safety

- Nothing is connected to real equipment: every value is computed or kept in memory.
- Nothing is sent but answers to the client. Requests for other units are not forwarded.
- A source address can change no more than the contents of the coils and holding
  registers, and at most `max_tracked_sources` addresses are remembered.
