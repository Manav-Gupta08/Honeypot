# RDP honeypot

The `rdp` plugin is a Remote Desktop server that looks like Windows Server 2019. It
records the username in the client's connection request and, for clients that use
Network Level Authentication (NLA), the NTLM answer of the login in the format
password crackers read. Clients that do not use NLA are read up to the settings
they send, which shows what they are and whether they scan for BlueKeep. No login
ever succeeds, and no desktop is ever shown.

| Property | Value |
|---|---|
| Plugin id | `rdp` |
| Protocol | `rdp` over TCP, default port 3389 |
| Interaction levels | 2 |
| Outbound network | none |
| Events | `authentication.attempt`, `client.identified`, `command.executed`, `exploit.attempt`, `protocol.violation`, plus the session and connection events |

```yaml
- plugin: rdp
  listen:
    - {host: 0.0.0.0, port: 3389}
  settings:
    netbios_name: APPSRV01
    key_directory: /var/lib/honeypot/tls
```

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `netbios_name` | string | `APPSRV01` | Computer name: 1 to 15 letters, digits and hyphens, starting with a letter or digit. |
| `netbios_domain` | string | `CORP` | NetBIOS domain name, with the same rules. |
| `dns_domain` | string | `corp.example.com` | DNS domain. The computer's DNS name is `<netbios_name>.<dns_domain>`, in lower case. |
| `os_version` | string | `10.0.17763` | Windows version in NTLM messages: major and minor (0 to 255) and build (0 to 65535). The default is Windows Server 2019. |
| `require_nla` | boolean | `false` | Refuse clients that do not offer NLA, as Windows does by default. When false, they get as far as sending their settings. |
| `key_directory` | path | none | Where the TLS certificate is kept, as `rdp-key.pem` and `rdp-cert.pem`. Without it a new one is made at every start. |

The TLS certificate is self-signed and names the computer's DNS name, as the
certificate Windows makes for Remote Desktop does. TLS 1.2 is the oldest version
accepted.

## Behaviour

A connection starts with an X.224 connection request, which is recorded as a
`command.executed` event such as `CONNECT protocols=TLS,CredSSP
cookie="mstshash=administrator"`:

- `protocols` lists the security protocols the client offers: `TLS`, `CredSSP`
  (NLA), `RDSTLS`, `CredSSP-EX` (NLA with an early authorization result) and
  `RDSAAD`, with unknown flags in hex, or `RDP` for none of them, which is the
  original RDP security. A request without negotiation data is written
  `RDP (no negotiation)`.
- `cookie` is the client's cookie, when it sends one: `mstshash=<username>` from
  Remote Desktop clients and most tools, or `msts=<routing token>` from a load
  balancer.

What follows depends on what the client offers:

- **NLA.** A client that offers `CredSSP` or `CredSSP-EX` is answered with the one it
  offered (`CredSSP-EX` if both), and the connection switches to TLS. The client then
  sends CredSSP messages that carry NTLM, inside SPNEGO or on its own. The server
  answers the NTLM negotiation with a challenge that names the configured domain,
  computer and DNS names and Windows version, and records the client's answer (see
  [logins](#logins)). The login is then refused with the CredSSP error code
  `STATUS_LOGON_FAILURE` (`0xC000006D`), for clients of CredSSP version 3 and
  later, and the connection is closed. A client whose first SPNEGO token is for
  Kerberos, but that lists NTLM, is asked to use NTLM instead. The client's password,
  which CredSSP sends only after NTLM succeeds, is never received.
- **`require_nla`.** When it is true, every other client is answered with the
  negotiation failure `HYBRID_REQUIRED_BY_SERVER` and disconnected.
- **TLS.** Otherwise, a client that offers `TLS` gets it, and then sends its settings
  over TLS.
- **Original RDP security.** Any other client gets the original RDP security, and
  sends its settings in plain text. Its confirmation carries negotiation data only
  when the client's request did.

The settings arrive in an MCS Connect Initial. The client's build, computer name,
RDP version, desktop size, keyboard layout and virtual channels are recorded as a
`client.identified` event, with the software `RDP client build <build>` and a
`detail` such as `name WIN-CLIENT; version 0x00080004; desktop 1280x1024; keyboard
layout 0x0409; channels rdpdr, rdpsnd, cliprdr, drdynvc`. The channels are also
recorded as a `command.executed` event, `MCS CONNECT channels=rdpdr,rdpsnd,...` (or
`channels=none`). The server then closes the connection without answering: it never
sends the server's settings or a certificate for the original RDP security.

`client.identified` is recorded once per connection: for NLA clients it is the
Windows version in their NTLM messages, as `NTLM <version>`, if they send one, and
for others their RDP client build.

### Logins

Each NTLM `AUTHENTICATE` message is recorded as an `authentication.attempt` event,
as by the [SMB honeypot](smb.md#logins):

- `method` is `ntlmv2`, `ntlmv1` or `anonymous`.
- `username`, `domain` and `workstation` are the names the client sent.
- `credential_hash` is the answer in the format of hashcat mode 5600 (NTLMv2) or
  5500 (NTLMv1). It is null for anonymous logins, for answers longer than 2048 bytes
  and for answers of no valid length.
- `password` is set when an NTLMv2 answer was computed from a common password or
  the username itself, as for the [database honeypots](../events.md#database-logins).
  Otherwise it is null. There are no credential rules: every login is refused.

## Events

| Rule id | Event | Meaning |
|---|---|---|
| `rdp-ms-t120-channel` | `exploit.attempt`, category `remote_code_execution`, confidence high | The client asked for a virtual channel named `MS_T120`, as scanners and exploits for BlueKeep (CVE-2019-0708) do. The evidence lists the channels. |

Only clients that do not offer NLA send their channels. BlueKeep scanners and
exploits usually do not offer it, because the flaw can be reached before a login
only on servers that do not require NLA.

Protocol violations have these reasons. Each closes the connection.

| Reason | Meaning |
|---|---|
| `rdp_not_tpkt` | The first message is not a TPKT packet, or the client closed the connection within its first 4 bytes. `raw_preview` holds what the client sent, which often shows what it really speaks. |
| `rdp_unexpected_message` | A later message is not a TPKT packet. |
| `rdp_invalid_length` | A TPKT length is shorter than 7 bytes, or longer than 4096 bytes for the connection request or 16384 bytes for the Connect Initial. |
| `rdp_invalid_connection_request` | The first packet is not a valid X.224 connection request, its cookie has no end within 1024 bytes, or its negotiation data has the wrong length. |
| `rdp_invalid_connect_initial` | The settings are not a valid MCS Connect Initial. |
| `tls_handshake_failed` | The TLS handshake failed. Scanners that only check which protocols are offered cause it too. |
| `credssp_invalid_message`, `credssp_message_too_large` | A CredSSP message is not valid DER, or is longer than 65536 bytes. |
| `credssp_unsupported_mechanism` | The login token neither carries an NTLM message nor lists NTLM. |
| `credssp_invalid_token` | The login token is malformed. |
| `credssp_unexpected_message` | A CredSSP message has no token, or an NTLM message came out of order. |
| `credssp_too_many_messages` | Four CredSSP messages came without a completed login. |

`raw_preview` holds at most 64 bytes, in hex.

## Client compatibility

Remote Desktop clients that use NLA, such as FreeRDP, report a failed logon. Clients
that do not are disconnected after sending their settings and report a connection
error. Scanners such as nmap's `rdp-ntlm-info` and `rdp-enum-encryption` scripts
read the server's names and version from the NTLM challenge and see every security
protocol accepted. Password guessers such as Hydra see every password refused, and
every guess is recorded with its hash. Clients that support only TLS 1.0 or 1.1
cannot connect.

## Safety

- Nothing is sent anywhere and nothing is written but the certificate. No login
  succeeds, so no desktop, clipboard, drive or other channel is ever opened.
- Every length in a message is checked before it is used. Connection requests are
  at most 4096 bytes, Connect Initials 16384 bytes and CredSSP messages 65536 bytes;
  at most 32 settings blocks and 31 channels are read.
