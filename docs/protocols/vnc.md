# VNC honeypot

The `vnc` plugin is a VNC (RFB) server. It records every password with the
challenge and answer in the format of John the Ripper's `vnc` mode. A password that
the credential rules accept opens an empty desktop, where every key typed and all
text pasted are recorded. It also detects clients that try to skip authentication.

| Property | Value |
|---|---|
| Plugin id | `vnc` |
| Protocol | `vnc` over TCP, default port 5900 |
| Interaction levels | 2 |
| Outbound network | none |
| Events | `authentication.attempt`, `authentication.success`, `client.identified`, `command.executed`, `exploit.attempt`, `protocol.violation`, plus the session and connection events |

```yaml
- plugin: vnc
  listen:
    - {host: 0.0.0.0, port: 5900}
  settings:
    credentials:
      - {username: "*", password: "123456"}
```

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `version` | `3.3`, `3.7` or `3.8` | `3.8` | RFB version the server announces. Clients may answer with an older one. |
| `authentication` | `vnc` or `none` | `vnc` | `vnc` asks for a password; `none` lets every client in, as an open server. |
| `credentials` | list of rules | none | Which passwords are accepted. See [credential rules](ssh.md#credential-rules) and [logins](#logins). VNC has no usernames, so the username of a rule is ignored. With no allow rule, every password is refused and only recorded. |
| `failure_delay_seconds` | number | `1.0` | Pause before a refused password is answered (0 to 10). |
| `desktop_name` | string | `ubuntu:1` | Name of the desktop: 1 to 255 printable ASCII characters. |
| `width`, `height` | integer | `1024`, `768` | Size of the desktop (64 to 4096 each). |
| `background` | string | `#2c001e` | Colour of the desktop, as `#rrggbb`. |

## Behaviour

- **Version.** The server announces its version, and the client's version line is
  recorded as a `client.identified` event with the line as the software, such as
  `RFB 003.008`. Both sides then speak the older of the two versions, as RFC 6143
  says: a client version other than 3.3, 3.7 and 3.8 counts as 3.3, except a later
  one, such as Apple's 3.889, which counts as 3.8.
- **Security.** The server offers one security type: VNC authentication or, with
  `authentication: none`, none. At version 3.3 the server decides; at 3.7 and 3.8
  the client chooses from the list. A client that chooses no authentication when it
  was not offered is reported as an [authentication bypass](#events) and refused.
  A client that chooses any other type that was not offered is refused with a
  `protocol.violation`.
- **Logins.** With VNC authentication, the server sends a random 16-byte challenge
  and records the client's answer. See [logins](#logins). A refused password is
  answered after `failure_delay_seconds`, and the connection is closed: VNC allows
  one attempt per connection. With no authentication, every client is recorded as an
  accepted login with the method `none` and an empty username. At version 3.8,
  refusals carry a reason, `Authentication failed` or `Security type not supported`.
- **Desktop.** After a login the server describes the desktop: its size, a 32-bit
  true colour pixel format and `desktop_name`. Clients may choose another true
  colour format of 8, 16 or 32 bits per pixel. A request for the whole screen or
  part of it is answered with one rectangle of the `background` colour, clipped to
  the screen: in RRE encoding when the client lists it, which takes a few bytes
  whatever the size, and otherwise in raw encoding, at most twice per connection;
  later requests are not answered. Requests for changes only are not answered, as nothing on the desktop changes.
  Mouse events are read and ignored.

### Logins

Each answer to a challenge is recorded as an `authentication.attempt` event:

- `method` is `vnc`, and `username` is empty.
- `credential_hash` is `$vnc$*<challenge>*<answer>`, both in upper-case hex, as John
  the Ripper's `vnc` mode reads it.
- `password` is set when the answer was computed from one of the candidate
  passwords: the passwords of the credential rules and common passwords. Otherwise it
  is null.

VNC authentication uses only the first 8 characters of a password, so a recovered
password has at most 8 characters, and a rule's password matches any password that
begins with the same 8 characters. The first rule whose password is `*` or matches
the recovered password decides whether the login is accepted. An accepted login is
also recorded as an `authentication.success` event.

### What is recorded

Key presses are put together into lines, like those typed at a shell, and each line
is recorded as a `command.executed` event with the tag `vnc:keyboard`. A line ends
at Return or keypad Enter, after 1024 keys, or when the connection ends. Backspace
removes the last key from the line. Printable characters are recorded as they are,
Tab as a tab, function keys as `<F1>` to `<F35>`, and some other keys by name, such
as `<Esc>`, `<Up>` or `<Delete>`. Keys pressed with Ctrl or Alt held are written
like `<Ctrl+c>` or `<Ctrl+Alt+Delete>`. Shift, Caps Lock and similar modifier keys
are not recorded, and any other key is written as its keysym in hex, such as `<0xff61>`.

Text the client puts on the clipboard is recorded as a `command.executed` event with
the tag `vnc:clipboard`, decoded as Latin-1 as the protocol defines it. Text in the
extended clipboard format, which is compressed, is recorded only by its size, as
`clipboard in the extended format, <n> bytes`.

## Events

| Rule id | Event | Meaning |
|---|---|---|
| `vnc-auth-bypass` | `exploit.attempt`, category `authentication_bypass`, confidence high | The client chose no authentication although the server did not offer it, as exploits of CVE-2006-2369 in RealVNC 4.1.1 do. The evidence names the type offered and the type chosen. |

Protocol violations have these reasons. Each closes the connection.

| Reason | Meaning |
|---|---|
| `vnc_invalid_version` | The client's first 12 bytes are not an RFB version line, or the client closed the connection before sending 12 bytes. `raw_preview` holds what it sent, which often shows what it really speaks. |
| `vnc_invalid_security_type` | The client chose a security type that was not offered. The detail names it. |
| `vnc_unsupported_pixel_format` | The client asked for a pixel format the server cannot draw: a colour map, other than 8, 16 or 32 bits per pixel, or a colour shifted outside the pixel. |
| `vnc_too_many_encodings` | The client listed more than 1024 encodings. |
| `vnc_clipboard_too_large` | Clipboard text longer than 262144 bytes. |
| `vnc_unknown_message` | A message of a type the server does not know. |

`raw_preview` holds at most 64 bytes, in hex.

## Client compatibility

Clients such as the vncdotool library log in, receive the desktop and send keys and
clipboard text. Scanners such as nmap's `vnc-info`, `vnc-brute` and `realvnc-auth-bypass` scripts
and password guessers such as Hydra work as against a real server; every guess is
recorded. Clients should send messages beyond the core protocol only after the server
announces support for them, which this server never does; one that sends them
anyway is disconnected with `vnc_unknown_message`.

## Safety

- Nothing is sent anywhere or written to disk. The desktop is a single colour that
  never changes; nothing a client types or pastes is acted on.
- Every message has a fixed size or a checked length. Clipboard text is at most
  262144 bytes and encoding lists at most 1024 entries. Raw screen updates, the only
  large replies, are sent at most twice per connection.
