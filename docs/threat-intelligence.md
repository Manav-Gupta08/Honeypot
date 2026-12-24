# Threat intelligence

Threat intelligence services know which addresses attack others, which files are malware and
which servers spread it. Honeypot can compare what it recorded with what they know, and can
write an [investigation](investigations.md) in a format that other tools read.

**Everything here is off until you list a service in the configuration**, and even then a
running sensor contacts none of them. Only the commands on this page and
`honeypot investigations show --enrich` connect to services, when you run them.

## Two kinds of services

| Service | `type` | Kind | What it learns |
|---|---|---|---|
| [VirusTotal](https://www.virustotal.com/) | `virustotal` | Lookup | Each hash, address, domain or URL that you look up |
| [AbuseIPDB](https://www.abuseipdb.com/) | `abuseipdb` | Lookup | Each address that you look up |
| [GreyNoise](https://www.greynoise.io/) Community | `greynoise` | Lookup | Each IPv4 address that you look up |
| [AlienVault OTX](https://otx.alienvault.com/) | `otx` | Feed | That you download |
| [MISP](https://www.misp-project.org/) | `misp` | Feed | That you download |
| TAXII 2.1 server | `taxii` | Feed | That you download |

- A **lookup** asks about one indicator. The service learns that somebody saw it, and from
  the key who that is. It may use what it is asked and share it with others: its terms say
  how.
- A **feed** is downloaded and compared on your machine. Nothing that a honeypot recorded is
  sent.

Prefer feeds, and enable lookups only for what you may share. As with every connection, each
service also sees the address you connect from.

## Setting up

Run these commands on a machine that may connect to the internet, which the sensor
[should not](deployment.md#analysing-on-another-machine). List the services you want in the
configuration file:

```yaml
threat_intelligence:
  database: ../var/intelligence.db
  withhold:
    - example.com
    - 192.0.2.0/24
  providers:
    - type: virustotal
      api_key_env: VIRUSTOTAL_API_KEY
      share: [sha256]
    - type: abuseipdb
      api_key_file: /etc/honeypot/abuseipdb.key
      share: [ip]
    - type: misp
      url: https://misp.example.com
      api_key_env: MISP_API_KEY
```

Every setting is in the [configuration reference](configuration.md#threat_intelligence).
Keys never belong in the configuration file. Name an environment variable or a file that
holds the key and that only you can read. A key is read when it is needed, so
`honeypot config validate` does not notice that one is missing.

Then use:

| Command | Purpose |
|---|---|
| `honeypot intelligence status -c FILE` | List the services, what each may be sent, how often it was asked and how many indicators it gave |
| `honeypot intelligence update -c FILE [FEED...]` | Download what is new in the feeds. Run it regularly, for example once an hour from a timer |
| `honeypot intelligence lookup -c FILE INDICATOR` | Ask about one address, domain, URL or SHA-256 hash. `--offline` only uses what is here already |
| `honeypot investigations show ID -c FILE --enrich` | Ask about everything in an investigation |

Without `--enrich`, `show` adds what the feeds and earlier answers say and sends nothing.

```console
$ honeypot intelligence update -c analysis.yaml
$ honeypot investigations show 2087eb2a -c analysis.yaml --enrich
```

## What is sent, and what never is

A lookup sends the indicator and your key. An indicator is sent only if its type is listed
under `share` for that service. There is no default for `share`: you have to decide.

These are never sent to any service, nor exported, even if their type is shared:

- addresses that are not public,
- host names of private networks, such as `files.corp` or `nas.local`, and names without a
  dot,
- URLs that contain a user name or password,
- anything that contains the value of a [canary token](canary-tokens.md) from the
  configuration,
- in an investigation, anything that contains an address of the sensor it was recorded at,
- anything that contains a text listed under `withhold`, and addresses in a range listed
  there. Upper and lower case do not matter.

The sensor knows only the addresses its connections arrive at. **If it is behind address
translation or in a container, add its public address and host names to `withhold`.**
Attackers often name the address they attack in their requests.

Nothing else leaves your machine:

- **Files are never uploaded.** Only the hash of a file is looked up.
- No commands, passwords, requests or events are sent.
- Nothing is reported to a service, and nothing is published to MISP or a TAXII server.
- The program identifies itself as `threat-intelligence-client/1`, which does not say that
  it is a honeypot.

Think before you share even hashes. If a file was made for one target, a lookup may tell its
author that it was found. URLs can contain names or data of a victim.

## Limits and cached answers

The database named by `database` keeps answers, downloaded indicators and the times of the
requests of the last seven days.

- A service is not asked again about the same indicator for `cache_hours`. An old answer is
  replaced when the service is asked again, and shown with its time until then.
- Requests are counted across runs, because services count for a day or a week. By default
  the limits are:

  | Service | Limit |
  |---|---|
  | VirusTotal | 4 per minute, 500 per day |
  | AbuseIPDB | 1,000 per day |
  | GreyNoise | 50 per week |
  | OTX | 60 per minute |
  | MISP, TAXII | none |

  The first three match the free plans when this was written. Set `limits` to those of
  yours.
- When a limit is reached, the command says so and goes on without that service. A download
  waits up to two minutes for a limit per minute.
- If a service asks for a pause (HTTP 429), it is left alone for the time it names, at most
  a day, or for five minutes if it names none.
- One investigation uses at most 25 requests to each service. Files with a malicious or
  suspicious verdict come first, then other files, source addresses, URLs, domains and
  addresses that were named.
- After two errors from a service, the command stops asking it for this investigation.

The limits are per database. If you delete it, or use the same key elsewhere, requests that
were made are not known.

**Read the terms of a service before you use it.** For example, the free public API of
VirusTotal must not be used in commercial products or services, nor in business workflows
that do not contribute new files.

## What the answers mean

An answer is the opinion of a service. It is shown with the time it was given, is never
turned into a fact about the attacker, and does not change the
[score](investigations.md#the-score) of an investigation.

| Shown as | VirusTotal | AbuseIPDB | GreyNoise |
|---|---|---|---|
| `malicious` | 3 or more engines say so | Abuse confidence of 75% or more | Classified as malicious |
| `suspicious` | 1 or 2 engines, or some call it suspicious | 25% to 74% | Classified as suspicious |
| `harmless` | never | never | Classified as benign |
| `unknown` | Not known, or nothing found | Below 25% | Not seen, or not classified |

`unknown` is not an all-clear. Addresses change hands, and one that is listed may belong to
a victim whose computer is abused.

## Feeds

| Service | What is used |
|---|---|
| OTX | The pulses you are subscribed to |
| MISP | Attributes meant for detection (`to_ids`) that are not on a warning list, from published events unless `published` is `false` |
| TAXII | Indicators with simple STIX patterns: values compared for equality, joined by `OR` |

Addresses, domains, URLs and SHA-256 hashes are used, and entries of other kinds are skipped
and counted. The first download goes back `max_age_days`, later ones start where the last
one ended. An indicator is dropped `max_age_days` after it was last received, earlier if the
feed sets an end, and at once when an OTX or TAXII feed takes it back. If a feed has more
than `max_indicators`, the oldest go first. A download that fails is started at the same
point the next time.

`url` is the server itself for OTX and MISP, and the collection for TAXII, such as
`https://taxii.example.com/api1/collections/<id>/`. For a TAXII server, `username` with
`secret_env` or `secret_file` is sent as HTTP Basic authentication, and a secret without a
user name as a bearer token.

A feed matches only identical values: a listed domain does not match its subdomains, nor an
address range the addresses in it.

## Sharing an investigation

```console
$ honeypot investigations export 2087eb2a investigation.json -c analysis.yaml --tlp green
```

This writes a STIX 2.1 bundle, which MISP, OpenCTI and other platforms can import. Nothing
is sent: what happens to the file is up to you. It holds

- the source addresses, files (as hashes), URLs, domains and addresses of the investigation,
- the ATT&CK techniques, each with whether it was observed or suspected,
- indicators for the source addresses, for files with a suspicious or malicious verdict and,
  with low confidence, for what clients named,
- a summary with the score and its factors.

It holds no commands, passwords or events, neither names the sensor nor gives its address,
and leaves out what [is never sent](#what-is-sent-and-what-never-is). Everything left out is
listed. Give the configuration with `-c`, or `withhold` and your canary tokens are not
known.

Indicators for source addresses end seven days after the last session, because addresses
change hands. `--tlp` marks the bundle for the Traffic Light Protocol, version 1, as
`white`, `green`, `amber` or `red`. The default is `amber`. The file is created with mode
`0600`, and an existing one is never overwritten. Exporting an investigation again gives the
same ids, so that the receiver can update what it has.

Look through a bundle before you share it. It says "honeypot", and with it that the
addresses attacked one.

## Security

- Connections use HTTPS with verified certificates. `ca_file` names those to trust instead
  of the ones of the system, for a server with a certificate of your own. Plain HTTP is
  accepted only for a service on the same machine.
- Redirects are not followed, so that a key goes to no other server.
- Answers are limited to 32 MiB and two minutes, and checked like input from outside.
- The proxies in `HTTPS_PROXY` and `NO_PROXY` are used, except for services on the same
  machine.
- The database is created with mode `0640`. Whoever reads it learns what you looked up.
- Text from services is escaped before it reaches the terminal, like that of attackers.

## Limitations

- GreyNoise is asked through its community service, which knows only IPv4 addresses.
- Automatic enrichment, alerts, and pushing to MISP or TAXII are not implemented.
- Lookups run one after the other, and wait for no limit.
