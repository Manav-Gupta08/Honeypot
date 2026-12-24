# S7comm honeypot

The `s7comm` plugin is a SIMATIC S7-300 controller that speaks S7comm, the protocol
Siemens programming software, operator panels and tools use. It runs a simulated process
whose values anyone can read and change. It records every request, password and loaded
program block, and recognises writes, stops and changes to the program.

| Property | Value |
|---|---|
| Plugin id | `s7comm` |
| Protocol | `s7comm` over TCP, default port 10102 |
| Interaction levels | 2 |
| Outbound network | none |
| Events | `command.executed`, `authentication.attempt`, `authentication.success`, `file.uploaded`, `exploit.attempt`, `service.enumerated`, `protocol.violation`, plus the session events |

```yaml
- plugin: s7comm
  listen:
    - {host: 0.0.0.0, port: 10102}
```

The standard port is 102. Publish it with the container runtime or a firewall redirect,
as described in the [deployment guide](../deployment.md).

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `device_profile` | string | `water-treatment` | Built-in [device profile](../device-profiles.md) with an `s7` section. `water-treatment` is the only one. |
| `device_profile_path` | path | none | A profile of your own, instead of `device_profile`. |
| `serial_number` | string or null | `null` | Serial number of the CPU, at most 24 characters. If it is null, a random one is chosen at each start, so that installations cannot be recognised by a common number. Set one to keep it across restarts. |
| `password` | string or null | `null` | Password of the CPU, 1 to 8 characters. See [Passwords](#passwords). |
| `max_block_bytes` | integer | `262144` | Most bytes accepted of one loaded block (1024 to 1048576). |
| `max_tracked_sources` | integer | `128` | Source addresses whose changes are remembered (1 to 10000). The least recently seen one is forgotten first. |

## The default device

`water-treatment` is a drinking water treatment line on a CPU 315-2 PN/DP.

| Address | Contents |
|---|---|
| `Q0.0` to `Q0.3` | Run the intake, chlorine dosing and distribution pumps, open the backwash valve |
| `I0.0` to `I0.2` | The three pumps are running |
| `DB1`, from byte 0, `REAL` | Raw water flow, turbidity, chlorine, pH, tank level in %, pressure |
| `DB2`, from byte 0, `REAL` | Setpoints of chlorine, pH and tank level, chlorine alarm limit |

`DB10`, the flags (`M`), the timers and the counters are zero. The inputs, outputs and
flags have 256 bytes each, and there are 256 timers and 256 counters. All of them keep
what is written, except that the process overwrites its measurements and inputs.

## Behaviour

- **Connections.** The CPU answers in rack 0 at slot 2, where an S7-300 has it, and at
  slot 0, which many tools try. A request for any other address is refused and the
  connection closed, as when no module is there.
- **Variables.** Bits, bytes, words, integers, reals, timers and counters can be read
  and written, several in one request. An answer that would not fit the negotiated
  message size is refused with error `0x8500`.
- **The process** reacts to writes and lasts for the source address, as described in
  [device profiles](../device-profiles.md#the-process).
- **Stop and start.** A stopped CPU keeps its memory, but its outputs have no effect:
  the pumps stand still and the flow is zero. The operating state is shown in status
  list `0x0424`. It lasts for the source address.
- **Identification.** The system status lists `0x0000`, `0x0011`, `0x001C`, `0x0131`,
  `0x0132`, `0x0232` and `0x0424` are served, and the single records `0x0111` and
  `0x011C`. Others are refused with error `0xD401`.
- **Program.** The blocks of the profile can be counted, listed, described, copied and
  deleted, and new ones loaded. A copied data block holds the current values, and a
  copied code block no code but the instruction that ends it. System blocks (`SFB` and
  `SFC`) and blocks a client loaded cannot be copied. A loaded block is hashed and
  thrown away: it appears in the list with its size but does nothing.
- **Clock.** It can be read and set. It runs in UTC.

S7comm-plus, which S7-1200 and S7-1500 controllers speak with their own programming
software, is not supported: the message is recorded as a violation and the connection
closed. Cyclic services, breakpoints, forcing and alarm messages get error `0x8104`.

### Passwords

Without a `password`, the CPU is unprotected, as many are. A client that sends a
password is told that none is needed.

With one, stopping and starting the CPU, copying, loading and deleting blocks, and the
other program services require it. Until the client has sent it on the same connection,
they are refused with error `0xD241`. Variables, status lists, the block list and the
clock stay open.

S7comm obfuscates passwords in a way that needs no key to undo, so every password is
recorded in clear text.

## Events

Each request is recorded as a `command.executed` event. Addresses are written the way
the programming software does: `READ VAR P#DB1.DBX0.0 BYTE 4` or
`WRITE VAR P#Q 0.0 BOOL 1 = 00`, with the written value in hex. A status list that does
not fit one message is fetched in parts, and each further part is recorded as
`USERDATA ... CONTINUE`.

| Tag | Requests |
|---|---|
| `ics:connect` | Connecting (`CONNECT tsap=0102 (rack 0, slot 2)`) and negotiating the message size |
| `ics:read` | Reading variables or the clock, and unsupported requests |
| `ics:write` | Writing variables |
| `ics:identify` | Status lists and block information |
| `ics:program` | Copying and loading blocks |
| `ics:control` | Stop, start and other services, setting the clock, and sending or clearing a password |

A password is recorded as an `authentication.attempt` event with the method
`s7-session-password` and an empty username, followed by `authentication.success` if it
is right. A loaded block is recorded as a `file.uploaded` event with the name of the
block, such as `OB1`, as the file name, and the size and SHA-256 of its content.
`truncated` is true if the block was larger than `max_block_bytes`, in which case the
connection is closed, or if the client did not finish it.

| Rule id | Event | Meaning |
|---|---|---|
| `s7-write` | `exploit.attempt`, category `process_control`, confidence medium | A write that the CPU accepted. The evidence names the points of the process it changed, the addresses and the values. |
| `s7-stop` | `exploit.attempt`, category `denial_of_service`, confidence high | Stop the CPU. |
| `s7-start` | `exploit.attempt`, category `device_control`, confidence medium | Start the CPU. |
| `s7-block-download` | `exploit.attempt`, category `controller_programming`, confidence high | Load a block into the CPU. |
| `s7-block-activate` | `exploit.attempt`, category `controller_programming`, confidence high | Make a loaded block part of the program (`_INSE`). |
| `s7-block-delete` | `exploit.attempt`, category `controller_programming`, confidence high | Delete a block (`_DELE`). |
| `s7-block-upload` | `exploit.attempt`, category `data_exfiltration`, confidence high | Copy a block from the CPU. |
| `s7-copy-to-rom` | `exploit.attempt`, category `controller_programming`, confidence medium | Save the program permanently (`_MODU`). |
| `s7-compress` | `exploit.attempt`, category `device_control`, confidence low | Compress the memory (`_GARB`). |
| `s7-clock-set` | `exploit.attempt`, category `device_control`, confidence medium | Set the clock. |
| `s7-identification` | `service.enumerated`, category `device_information` | Read the module or component identification. |
| `s7-protection` | `service.enumerated`, category `device_information` | Read how the CPU is protected. |
| `s7-block-list` | `service.enumerated`, category `controller_program` | Count, list or describe blocks. |

Requests that need the password are reported even if they are refused. Each
`service.enumerated` rule is reported once per session and the others for every request.

In the terms of the protocol, *download* means from the programming computer to the
controller. The events are named from the honeypot's side, so a download is a
`file.uploaded` event.

| Violation reason | Meaning |
|---|---|
| `s7_malformed` | Not an S7comm message, S7comm-plus, a message larger than 16 KiB, or a loaded block that is too large |
| `s7_incomplete` | The connection was closed in the middle of a message |

## Client compatibility

The python-snap7 client connects, reads and writes, identifies the CPU, lists, copies
and loads blocks, stops and starts the CPU, sets the clock and sends passwords. nmap's
`s7-info` script shows the module, version, names and serial number, and its version
detection reports a Siemens S7 PLC.

## Safety

- Nothing is connected to real equipment: every value is computed or kept in memory.
- A loaded block is hashed and never interpreted or run. Only the
  [malware collection](../malware-collection.md) keeps it, if it is enabled.
- Nothing is sent but answers to the client and, while it loads a block, the requests
  for its parts on the same connection. Connections meant for another network are
  refused.
- A source address can change no more than the contents of the memory areas and 256
  entries of the block list, and at most `max_tracked_sources` addresses are remembered.
