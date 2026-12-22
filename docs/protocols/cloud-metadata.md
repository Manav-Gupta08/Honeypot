# Cloud metadata honeypot

The `cloud-metadata` plugin is the metadata service of a cloud instance, as AWS, Google
Cloud and Azure offer it at `169.254.169.254`. Attackers read it, often through a
vulnerable web application, to steal the credentials of the instance. This one describes
an instance that does not exist and hands out made-up credentials. Each one is a [canary
token](../canary-tokens.md), so any honeypot of the sensor recognises it when it is used.

| Property | Value |
|---|---|
| Plugin id | `cloud-metadata` |
| Protocol | `http` (HTTP/1.1) over TCP, default port 8169 |
| Interaction levels | 2 (simulated application state) |
| Outbound network | none |
| Events | `request.received`, `exploit.attempt`, `service.enumerated`, `canary.triggered`, `protocol.violation`, plus the session and connection events |

```yaml
- plugin: cloud-metadata
  listen:
    - {host: 0.0.0.0, port: 8169}
  settings:
    provider: aws
```

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `provider` | string | `aws` | Whose service to imitate: `aws`, `gcp` or `azure`. |
| `account_id` | string | `"123456789012"` | AWS account number, 12 digits. Also used as the Google Cloud project number. The default is the number that AWS uses in its documentation. |
| `project_id` | string | `web-platform-prod` | Google Cloud project. Also used as the Azure resource group. |
| `region` | string or null | `null` | Region of the instance. By default `us-east-1`, `us-central1` or `eastus`. |
| `instance_name` | string | `web01` | Name of the instance (Google Cloud and Azure). |
| `instance_type` | string or null | `null` | Type of the instance. By default `t3.medium`, `e2-medium` or `Standard_B2s`. |
| `private_address` | IPv4 address | `10.0.2.15` | Address inside the cloud network. |
| `public_address` | IPv4 address | `203.0.113.24` | Public address. Set it to the address of the decoy. |
| `role` | string | `web-app-role` | Role (AWS) or service account (Google Cloud) whose credentials are handed out. |
| `credential_lifetime_seconds` | integer | `21600` | How long AWS credentials claim to work (900 to 86400). |
| `require_token` | boolean | `false` | Refuse AWS requests without a session token, as instances that allow only IMDSv2 do. |
| `user_data` | string or null | `null` | Startup script of the instance, at most 16384 characters. By default one that holds a made-up database password. |
| `uptime_days` | number | `37.0` | How long the instance appears to have been running when the honeypot starts (0 to 3650). |
| `max_header_bytes` | integer | `32768` | Largest request head (1024 to 262144). |
| `max_body_bytes` | integer | `1048576` | Largest request body read (1024 to 16777216). |
| `body_preview_bytes` | integer | `4096` | Body bytes kept in `request.received` events (up to 16384). |
| `max_requests_per_connection` | integer | `100` | Requests served on one connection (1 to 10000). |
| `keep_alive` | boolean | `true` | Keep connections open between requests. |
| `max_tracked_sources` | integer | `128` | Source addresses whose credentials are remembered (1 to 10000). The least recently seen one is forgotten first. |

Do not put real values into `user_data`: it is shown to everyone.

## Behaviour

### AWS

- **Paths.** The tree below `/latest/meta-data/` and `/1.0/meta-data/`, with the network
  interface, placement and instance profile, `/latest/user-data`, and the identity document
  below `/latest/dynamic/instance-identity/`. Directories are listed as text.
- **Session tokens.** `PUT /latest/api/token` with
  `X-aws-ec2-metadata-token-ttl-seconds` between 1 and 21600 returns a token, as IMDSv2
  does. It is refused with 403 if the request has an `X-Forwarded-For` header. Requests
  without a token work too, unless `require_token` is set. A wrong or expired token gets
  401.
- **Credentials.** `/latest/meta-data/iam/security-credentials/<role>` returns a temporary
  access key. Its ID encodes `account_id`, as real ones do, because some tools read it.
- The signatures of the identity document are random, so they do not verify.

### Google Cloud

- **Paths.** The tree below `/computeMetadata/v1/`, with `?recursive=true` and `?alt=json`.
  Requests need the header `Metadata-Flavor: Google`; others get 403.
- **Credentials.** `instance/service-accounts/default/token` returns an access token and
  `.../identity?audience=...` a signed identity token whose signature is random.
- The startup script is at `instance/attributes/startup-script`.

### Azure

- **Paths.** `/metadata/instance` and everything below it, as JSON or with `format=text`.
  Requests need the header `Metadata: true` and an `api-version` parameter in the form of a
  date, and must not have an `X-Forwarded-For` header; others get 400.
- **Credentials.** `/metadata/identity/oauth2/token?resource=...` returns an access token
  for the resource, whose signature is random.
- The startup script is in `compute/userData`, encoded in base64.

### Credentials

Each source address gets credentials of its own, and gets the same ones again until
shortly before they expire. Google Cloud identity tokens are the exception: every request
gets a new one. No cloud provider knows any of these credentials.

The [S3 honeypot](s3.md) accepts the AWS access keys, so an attacker who tries them there
gets further. A canary token is recognised in what clients send to the honeypots of this
sensor. Use of a credential at the real cloud provider cannot be seen.

## Events

| Rule id | Event | Meaning |
|---|---|---|
| `metadata-credentials` | `exploit.attempt`, category `credential_access`, confidence high | Request for the credentials of the instance |
| `metadata-user-data` | `exploit.attempt`, category `credential_access`, confidence medium | Request for the startup script. For Google Cloud also a recursive request that includes it. |
| `metadata-instance` | `service.enumerated`, category `cloud_metadata` | Any other request for the description of the instance |

Requests are reported even if they are refused, for example because a header is missing.
For Azure, reading the whole of `/metadata/instance` includes the startup script but is
reported as `metadata-instance`. The [web attack rules](http.md) of the HTTP honeypot
apply as well, except the one for requests to metadata services.

| Canary | Issued with |
|---|---|
| `metadata-aws-key` | An AWS access key. The access key ID is what is recognised. |
| `metadata-gcp-token`, `metadata-gcp-identity` | A Google Cloud access or identity token |
| `metadata-azure-token` | An Azure access token |
| `metadata-database-password` | The password in the default startup script |

## Limitations

- IPv6, spot instance notices, tags and maintenance events are not simulated, and neither
  are the attested documents of Azure.
- The versions of the interface in the path (AWS) or `api-version` (Azure) all give the
  same answers.
- The HTTP honeypot does not fetch addresses for attackers, so it never leads them here. It
  recognises requests that try to reach a metadata service with its
  `ssrf-cloud-metadata` rule.

## Deployment

A real metadata service answers at `169.254.169.254` on port 80 and only to its own
instance. A few ways to use this one:

- **Inside a lab network or on a decoy machine**, redirect the well-known address to the
  honeypot, so that anyone who breaks into the machine finds it. With iptables, on the
  decoy machine:

  ```console
  # iptables -t nat -A OUTPUT -d 169.254.169.254 -p tcp --dport 80 \
      -j DNAT --to-destination 192.0.2.10:8169
  ```

  Never do this on a real cloud instance, whose own software needs the real service.
- **On the internet**, on port 80 of an address of its own. Scanners look for proxies that
  expose a metadata service by accident. The compose file does not publish it.
