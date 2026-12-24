# Canary tokens

A canary token is a made-up value that has no use: a password, an access key, an address
or a name that nobody would send unless they took it from a decoy. When one appears in
what a client sends to any honeypot, the sensor records a `canary.triggered` event. It
means that something was stolen earlier, and often shows who the thief is.

There are two kinds: tokens that you plant and tokens that the honeypots issue.

## Tokens that you plant

Add them at the top level of the configuration:

```yaml
canary_tokens:
  - name: wiki-vpn-password
    value: Summer-Lake-4471
    kind: credential
  - name: finance-share
    value: files.corp.example.com
    kind: hostname
```

| Key | Type | Default | Description |
|---|---|---|---|
| `name` | string | required | Names the token in events. Same character rules as `sensor.id`. |
| `value` | string | required | What to recognise, 8 to 1024 characters. |
| `kind` | string | `credential` | `credential`, `url`, `hostname`, `document` or `other`. Only copied into events. |

Up to 256 tokens are allowed, each with its own name and value. The value is found
anywhere in a text, in upper or lower case, so choose one that nothing else contains.

Then put the value where an attacker may find it:

- in a document, a wiki page, a password store or a configuration file on a real system,
- in the files of a [custom system profile](simulated-system.md#custom-profiles) or in the
  decoy data of a honeypot, such as the `user_data` of the [cloud
  metadata](protocols/cloud-metadata.md) or the `buckets` of the [S3](protocols/s3.md)
  honeypot.

Use only made-up values, never a password that works somewhere.

## Tokens that the honeypots issue

The cloud honeypots make credentials for each source address, and remember to which
address they gave each one:

| Honeypot | Canaries |
|---|---|
| [Cloud metadata](protocols/cloud-metadata.md) | `metadata-aws-key`, `metadata-gcp-token`, `metadata-gcp-identity`, `metadata-azure-token`, `metadata-database-password` |
| [S3](protocols/s3.md) | `s3-aws-key`, `s3-password` |
| [Docker](protocols/docker.md) | `docker-aws-key`, `docker-password` |
| [Kubernetes](protocols/kubernetes.md) | `kubernetes-aws-key`, `kubernetes-password`, `kubernetes-service-account` |

They need no configuration. The S3 honeypot accepts the access keys that any of these
honeypots issued, and the Kubernetes honeypot accepts the service account tokens it issued.

An issued token is recognised only as a whole word and in the exact case. The newest
20,000 are remembered, until the sensor stops. Afterwards the made-up credentials of
earlier runs are not recognised any more. Plant tokens for anything that has to last.

## The event

`canary.triggered` belongs to the session in which the token appeared, and follows the
event that contains it:

```json
{
  "type": "canary.triggered",
  "honeypot": "s3",
  "source": {"ip": "198.51.100.7", "port": 50112},
  "data": {
    "canary": "metadata-aws-key",
    "kind": "credential",
    "field": "username",
    "issued_by": "metadata",
    "issued_to": "203.0.113.45",
    "related_event_id": "1b9f0c4e-6a2d-4c3b-8e7f-0d5a9c2b4e61"
  }
}
```

| Field | Meaning |
|---|---|
| `canary` | Name of the token |
| `kind` | Its kind. Issued tokens are of kind `credential`. |
| `field` | The field of the related event that contains the token |
| `issued_by` | Name of the honeypot instance that handed the token out, or null for a planted one |
| `issued_to` | Address the token was given to, or null for a planted one |
| `related_event_id` | The event that contains the token |

If `issued_to` differs from `source`, a stolen credential was passed on, or the attacker
uses several addresses. `honeypot investigations` links the session that used a token to the
one that received it. See [investigations](investigations.md).

Each token is reported once per session, and at most 64 tokens per session. Tokens are
looked for in every event that a honeypot records, so also in passwords, commands, requests,
database queries and mail, in plain text or percent-encoded. They are not found
where an event does not show them:

- in text that is cut off, because a body or a value is longer than what events keep,
- in other encodings, such as base64, compressed data or hashed logins. HTTP Basic logins
  are decoded, so they are covered.
- in the content of files, which events describe by hash. This includes collected
  [samples](malware-collection.md).

## Limitations

- Only traffic to this sensor is examined. Use of a token on a real system or at a cloud
  provider goes unnoticed.
- Several sensors do not share the tokens they issue. Planted tokens work on every sensor
  whose configuration contains them.
- Documents that report their being opened, and addresses that alert when they are visited,
  are not generated. A planted URL or host name is recognised if it leads to a honeypot of
  this sensor, for example in the `Host` header of a request or in a DNS query.
