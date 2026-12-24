# Investigations

A sensor on the internet records thousands of sessions a day, most of them from programs
that knock once and leave. The `investigations` commands put sessions that belong together
into one *investigation*, name the behaviours and the MITRE ATT&CK techniques in it, and
score it, so that the ones worth reading come first. Everything they say can be traced to
recorded events.

```
  recorded events -> summary of each session -> links between sessions -> investigations
                                                                              |
                         behaviours and techniques -> score with its factors <+
```

The commands work on the SQLite database of a sensor and only read it. They can run while
the sensor does, and need no setup:

```console
$ honeypot investigations list
$ honeypot investigations show 2087eb2a
```

Nothing is computed inside the sensor and nothing is stored. After an upgrade, or after you
change a setting, the same commands judge old events by the new rules.

## Commands

| Command | Purpose |
|---|---|
| `honeypot investigations list` | Investigations, highest score first. Filters: `--min-score`, `--source-ip`, `--technique`, `--limit` (default 50) |
| `honeypot investigations show ID` | One investigation: the factors of its score, techniques, timeline, the reasons why its sessions belong together, files and indicators |
| `honeypot investigations export ID FILE` | Write one as a STIX 2.1 bundle for other tools. See [sharing an investigation](threat-intelligence.md#sharing-an-investigation) |

All three read `var/honeypot.db`, the database given with `--database`, or the SQLite sink
of a configuration file given with `-c`. Only `-c` applies the [settings](#settings) of that
file.

`--since` says how far back to look: `90m`, `24h`, `7d` or `all`. The default is `24h`.
Sessions that were open at that moment are included from their start.

An investigation has the id of its first session, so the id stays the same while sessions
are added. If its first session is older than the period you look at, it goes by the first
one within that period. `show` and `export` accept the id of any session in it, or the start
of one.

`list` and `show` print JSON with `--json`, `list` one object per line. `show --enrich` asks
[threat intelligence](threat-intelligence.md) services about the investigation. Without it,
no command here connects to anything.

```console
$ honeypot investigations show 5b466f08
id:          2087eb2a-81dd-414e-92f6-a6411e4fbab7
score:       100 of 100 (critical), confidence high
...
why this score:
   40  Use of a canary token, seen once: metadata-aws-key (high confidence)
...
   25  Movement between systems, seen once: metadata-aws-key from cloud-metadata used at s3 (high confidence)
...
why these sessions belong together:
  5b466f08 and a1542739 (high): came from 203.0.113.45 within a short time; used the token metadata-aws-key that cloud-metadata gave to 203.0.113.45
```

## Which sessions belong together

Sessions are linked by what they share, and every link has its reasons and a confidence.

| Shared | Same source address | Different addresses |
|---|---|---|
| An SSH key that was offered | high | high |
| A delivered file, by its hash | high | medium |
| A URL, domain or address that the client named | high | medium |
| A planted [canary token](canary-tokens.md) | high | medium |
| An issued canary token: the visit that received it and the session that used it | high | high |
| A user name with the same password | medium | not linked |
| The client software | medium | not linked |
| An attack rule that matched | medium | not linked |
| Nothing else, but no pause longer than `burst_seconds` between them | low | not linked |

An address alone links nothing. Many people can be behind one address and addresses change
hands, so sessions of one address that are hours apart, with nothing else in common, stay
separate investigations. Further rules keep unrelated sessions apart:

- Everything but the last row links only sessions with at most `window_hours` between them.
- What more than `max_shared_sources` addresses share is common, such as the file that a
  large botnet spreads. It links no two addresses, and `show` lists it as too common.
- Well-known hosts that unrelated clients use, such as `github.com` or `ifconfig.me`, link
  nothing. A full URL of a file on one of them does.
- Files of fewer than 16 bytes link nothing, as they may be empty or a test.
- UDP packets can be sent in the name of any address. Links between UDP sessions of the same
  address, or between one and a TCP session, therefore have low confidence, unless an issued
  token links them.

The confidence of an investigation is that of the weakest link needed to hold it together.
If it is low, look at the reasons before you treat its sessions as one attack.

**Links join sessions, not people.** Two attackers who use the same malware may end up in
one investigation, and one attacker with several addresses in several. What sessions share
is shown because it is worth seeing. It does not prove who was behind them.

## Behaviours

| Behaviour | Weight | Recognised from |
|---|---|---|
| `canary-use` | 40 | Use of a canary token |
| `malware-delivery` | 40 | Commands that download, received files, and collected samples with a suspicious or malicious verdict |
| `impact` | 40 | Deleted data, ransom notes, miners, stopped services or controllers, denial of service |
| `exploitation` | 35 | Attack rules, such as SQL injection, command injection or a known exploit |
| `privilege-escalation` | 35 | Container escapes, changed roles |
| `device-tampering` | 35 | Changed settings, values, firmware or programs of routers, cameras and controllers |
| `credential-access` | 30 | Requests for files, metadata or secrets that hold credentials, and commands that read them |
| `persistence` | 30 | New accounts, SSH keys, scheduled tasks and services, changed passwords |
| `path-traversal` | 25 | Attempts to read files outside of what a service offers |
| `lateral-movement` | 25 | A token from one honeypot used at another, logins to other systems from a shell, and a login that one honeypot accepted tried at another |
| `execution` | 20 | Commands that run a delivered program, and code run in containers or through SMB |
| `evasion` | 20 | Cleared logs and command history, disabled defences |
| `password-guessing` | 15 | At least `min_login_attempts` different logins |
| `password-spraying` | 15 | Five or more user names, with at most one password for every three of them |
| `command-sequence` | 15 | Three or more kinds of commands in one session, such as reconnaissance, download and execution |
| `data-access` | 15 | Files, mail, objects and programs that were read, and data sent elsewhere |
| `proxy-abuse` | 15 | Tests for an open proxy, mail relay or resolver, and attempts to use one |
| `reconnaissance` | 5 | Enumeration, known scanning tools, commands that describe the system |
| `service-discovery` | 5 | Three or more services that one address connected to |
| `repeated-logins` | 5 | At least `min_login_attempts` attempts, but fewer different logins |
| `repeated-attack` | 5 | The same attack rule in three or more sessions |

Each has a confidence:

- For a finding of a honeypot it is mostly that of the [rule](events.md) that matched.
- An uploaded file by itself is low, a suspicious sample medium and a malicious one high.
- Password guessing is medium, and high from 20 different logins on. It is low if there are
  too few different ones only because the protocol does not show the password.
- A login that worked at one honeypot and is tried at another is low, because it may be part
  of a list of common passwords.

## The score

The score is a sum. Each behaviour adds its weight once, however often it was seen: all of
it at high confidence, 70% at medium and 40% at low. Two more factors describe the whole:

| Factor | Weight | Added when |
|---|---|---|
| `several-services` | 10 | Two or more honeypots saw a login or more than discovery and reconnaissance |
| `several-tactics` | 10 | The observed techniques belong to four or more ATT&CK tactics |

The sum is cut at 100. `show` lists every factor with its points, an example and, with
`--json`, the ids of up to five events behind it.

| Score | Priority |
|---|---|
| 75 to 100 | critical |
| 50 to 74 | high |
| 25 to 49 | medium |
| 0 to 24 | low |

**A score is an order for reading, not a measurement.** The weights are judgements of the
developers, were not validated against data, and can be changed in the configuration. A
score of 80 is no probability of 80%, and says nothing about damage: a honeypot has nothing
to lose. The confidence next to the score says how certain the factors are that at least
half of its points come from.

What threat intelligence services say is shown beside the score and does not change it.

## ATT&CK techniques

Findings and commands are mapped to MITRE ATT&CK, version 20.2, for enterprise systems and
industrial control systems. This release uses 107 techniques. Each one is

- **observed**, if what the client sent is itself an instance of the technique, such as
  `wget` in a shell for *Ingress Tool Transfer*, or
- **suspected**, if the technique is the likely purpose, such as *Valid Accounts* for a
  login that was accepted.

Neither means that an attack succeeded. Observed techniques come first in the output.

Where a honeypot has a rule for an attack, the mapping follows that rule. The tables are in
[`classification.py`](../src/honeypot/analysis/classification.py), those for shell commands
in [`shell.py`](../src/honeypot/analysis/shell.py), and the names and tactics in
[`attack.py`](../src/honeypot/analysis/attack.py). Attack rules of [plugins](plugins.md)
that the tables do not know count as `exploitation` or `reconnaissance`, without a
technique, unless their category is a known one.

MITRE ATT&CK is a registered trademark of The MITRE Corporation, whose [terms of
use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/) apply to it.

## Settings

The section `investigations` of the [configuration](configuration.md#investigations) sets
the limits above and the weights. For example, to ignore reconnaissance and put stolen
tokens first:

```yaml
investigations:
  window_hours: 72
  weights:
    reconnaissance: 0
    canary-use: 80
```

## JSON output

| Field | Meaning |
|---|---|
| `id`, `first_seen`, `last_seen`, `sources`, `instances`, `event_count` | What the investigation covers |
| `confidence` | How sure it is that the sessions belong together. Null for a single session |
| `score` | `value`, `priority`, `confidence`, and `factors` with `name`, `weight`, `confidence`, `points`, `explanation` and `events` |
| `behaviours` | `name`, `title`, `confidence`, `count`, `first_seen`, `last_seen`, `events` and `examples` |
| `attack_version`, `techniques` | The same for each technique, with `id`, `name`, `tactics`, `matrix`, `url` and `status` |
| `files`, `indicators` | Delivered files with the verdict on them; URLs, domains and addresses that clients named |
| `sessions` | The sessions in order, with the behaviours of each |
| `links` | The links that hold the sessions together: `sessions`, `confidence` and `reasons` |
| `common_values` | What was too common to link sessions |
| `threat_intelligence` | Only from `show`, if the configuration lists services. See [threat intelligence](threat-intelligence.md) |

`events` holds up to five event ids and `examples` up to three excerpts; `count` counts all.
Excerpts come from attackers. The text output escapes control characters, and JSON is ASCII
only, but treat the content as hostile in whatever you feed it to.

## Performance

Events are read one after the other, and only a summary of each session is kept in memory.
In a test, 200,000 events took about 11 seconds and 225 MB of memory. A shorter `--since` is
faster, as events have an index on time.

## Limitations

- Only what one database holds is linked. Events of several sensors are analysed together if
  they are in the same database, but collecting them in one is up to you until distributed
  deployment is implemented.
- Commands are read as text. A command that is assembled from variables or decoded first is
  mapped only as far as its text shows it, and a program is recognised by its name.
- The rules find what is known. New attacks show up as plain requests or commands, with a
  low score, so look at the sessions with the lowest scores now and then.
- An investigation says what was attempted against a decoy. It does not show whether the
  same source attacked your real systems.
- Behind a proxy or a load balancer, or where address translation hides the clients, all
  sessions have the same source address, and those close in time end up in one
  investigation.
- Session ids, not names, identify investigations. There is no way yet to assign, comment on
  or close one; this is planned with the dashboard.
