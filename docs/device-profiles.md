# Device profiles

The [Modbus](protocols/modbus.md), [S7comm](protocols/s7comm.md) and
[BACnet](protocols/bacnet.md) honeypots imitate industrial devices that run a process,
such as a pump and the flow it causes. A device profile describes one such device in
YAML: who made it, the values of its process, and where each protocol has them.
Honeypots that use the same profile show the same plant.

| Profile | Device | Modbus | S7comm | BACnet |
|---|---|---|---|---|
| `pump-station` | Wastewater pump station on a Schneider Electric Modicon M340 | default | | |
| `water-treatment` | Drinking water treatment line on a SIMATIC S7-300 | yes | default | |
| `air-handling` | Air handling unit of an office floor on a building controller | yes | | default |

Set `device_profile` to use another built-in profile, or `device_profile_path` to load
your own file. A relative path is resolved from the directory of the configuration file.
A profile without a section for the honeypot's protocol is refused when the
configuration is validated.

## The process

Values are computed from the time and the settings, not stored:

- A **measurement** moves up and down around its level: `value`, or the setting it
  `tracks`. If it `follows` a switch, it is zero while the switch is off.
- A **status** is on or off, and off while the switch it `follows` is off.
- A **setting** is a number and a **switch** is on or off. Clients can change both.

Stopping a pump therefore stops its flow, and raising a setpoint raises the level that
tracks it. Because the values depend only on the time, two honeypots with the same
profile agree at every moment. They do not share changes, however: what is written over
Modbus is not seen over S7comm.

Changes are kept in memory for the source address that made them, for at most
`max_tracked_sources` addresses. Nobody sees what others changed, and restarting the
honeypot resets everything.

The process has no inertia, so a value changes at once, and it has no limits: a level
setpoint of 100 m gives a level of about 100 m. Alarms do not react.

## Writing a profile

This is a complete profile for Modbus and BACnet:

```yaml
name: boiler-room
description: Heating of an apartment building

modbus:
  unit_ids: [1]
  vendor_name: Example Controls
  product_code: EC-100
  revision: v1.4

bacnet:
  device_id: 1200
  vendor_id: 24
  vendor_name: Example Controls
  model_name: EC-100
  firmware: "1.4"
  software: "2.0"
  object_name: BOILER-1

points:
  - name: burner
    description: Run the burner
    kind: switch
    value: 1
    modbus: {table: coil, address: 0, encoding: bool}
    bacnet: {object: binary-output, instance: 1}
  - name: flow_setpoint
    description: Temperature of the heating water
    unit: C
    kind: setting
    value: 65
    modbus: {table: holding, address: 0, encoding: uint16, scale: 10}
    bacnet: {object: analog-value, instance: 1}
  - name: flow_temperature
    description: Measured temperature of the heating water
    unit: C
    kind: measurement
    tracks: flow_setpoint
    follows: burner
    swing: 1.5
    period_seconds: 900
    modbus: {table: input, address: 0, encoding: uint16, scale: 10}
    bacnet: {object: analog-input, instance: 1}
```

A file may be 256 KiB in size and have 500 points. Texts are printable ASCII of at most
64 characters unless noted otherwise. Unknown keys are refused, and so are two points at
the same address and points outside the device's memory.

### Points

| Key | Type | Default | Description |
|---|---|---|---|
| `name` | string | required | Letters, digits and `_`, starting with a letter. It is the BACnet object name and appears in recorded evidence. |
| `description` | string | empty | Shown by BACnet and in recorded evidence. |
| `unit` | string | empty | Unit of the value. BACnet shows `A`, `V`, `%`, `Hz`, `m`, `W`, `kW`, `Pa`, `kPa`, `bar`, `C`, `F`, `l/s`, `ppm`, `rpm` and `m3/h`, and reports any other as no unit. |
| `kind` | string | required | `measurement`, `status`, `setting` or `switch`. |
| `value` | number | `0` | The level of a measurement, or the initial value. 0 or 1 for a status or switch. |
| `swing` | number | `0` | How far a measurement moves up and down. |
| `period_seconds` | number | `600` | How long one such movement takes, at least 1. |
| `follows` | string | none | A switch: while it is off, the measurement or status is zero. |
| `tracks` | string | none | A setting that a measurement stays close to, instead of `value`. |
| `modbus`, `s7`, `bacnet` | mapping | none | The address of the point in that protocol. |

### Modbus

| Key of `modbus` | Default | Description |
|---|---|---|
| `unit_ids` | `[1]` | Unit ids that answer, from 1 to 247. |
| `vendor_name` | empty | Maker of the device. If it is empty, the device does not support identification. |
| `product_code`, `revision` | empty | Model and version, given with the maker's name. |
| `vendor_url`, `product_name`, `model_name`, `application_name` | empty | Further identification, left out if empty. |
| `coils`, `discrete_inputs`, `input_registers` | `256` | Size of these tables (1 to 9999). |
| `holding_registers` | `512` | Size of this table (1 to 9999). |

The address of a point:

| Key | Default | Description |
|---|---|---|
| `table` | required | `coil`, `discrete`, `input` or `holding`. |
| `address` | required | Number of the coil or first register as sent on the wire, from zero. |
| `encoding` | `uint16` | `bool` in the `coil` and `discrete` tables; `int16`, `uint16`, `int32`, `uint32` or `float32` in the others. A 32-bit value takes two registers, high word first. |
| `scale` | `1` | The register holds the value times this. |

### S7comm

| Key of `s7` | Default | Description |
|---|---|---|
| `order_number` | required | Order number of the CPU, at most 20 characters. |
| `hardware_version`, `firmware` | `1`, `[3, 2, 6]` | Versions of the module. |
| `system_name`, `module_name`, `module_type` | required | Names given in the component identification: at most 24, 24 and 32 characters. |
| `plant` | empty | Plant identification, at most 32 characters. |
| `pdu_size` | `240` | Largest message the CPU accepts (112 to 960). |
| `data_blocks` | none | Size in bytes of each data block by number, such as `{1: 64}`. |
| `code_blocks` | none | Numbers of the blocks of each type: `OB`, `FB`, `FC`, `SFB` and `SFC`. |

The address of a point:

| Key | Default | Description |
|---|---|---|
| `area` | required | `I`, `Q`, `M`, or a data block such as `DB1`. The first three have 256 bytes each. |
| `offset` | required | Number of the first byte. |
| `bit` | none | Number of the bit from 0 to 7, for `bool` only. |
| `encoding` | `float32` | As for Modbus. |

### BACnet

| Key of `bacnet` | Default | Description |
|---|---|---|
| `device_id` | required | Instance number of the device (0 to 4194302). |
| `vendor_id`, `vendor_name` | required | The maker's number and name. |
| `model_name`, `firmware`, `software`, `object_name` | required | Properties of the device object. |
| `location`, `description` | empty | Further properties, left out if empty. |

The address of a point has an `object` (`analog-input`, `analog-output`, `analog-value`,
`binary-input`, `binary-output` or `binary-value`) and an `instance` number. A status or
switch needs a binary object, and a measurement or setting an analog one. Whether
clients can write to it depends on the kind of the point, not on the type of object.
