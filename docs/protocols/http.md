# HTTP honeypot

The `http` plugin serves HTTP/1.1, and HTTPS when a listen entry has a `tls` section.
It imitates a web application described by a *profile*. It records every request,
captures credentials and uploads, and classifies attacks.

| Property | Value |
|---|---|
| Plugin id | `http` |
| Protocol | `http` over TCP, default port 8080 |
| Interaction levels | 1 (static responses), 2 (application behaviour) |
| Outbound network | none |
| Events | `request.received`, `authentication.attempt`, `file.uploaded`, `exploit.attempt`, `service.enumerated`, `protocol.violation`, plus the session and connection events |

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `profile` | string | `nginx-default` | Built-in profile to serve. |
| `profile_path` | path | none | Directory of a custom profile. Cannot be combined with `profile`. |
| `variables` | mapping | `{}` | Values for variables the profile declares. Unknown names are errors. |
| `max_header_bytes` | integer | `16384` | Maximum size of the request line and headers (1024 to 262144). Larger requests get `431`. |
| `max_body_bytes` | integer | `131072` | Maximum body bytes read and analysed (0 to 16 MiB). Larger bodies get `413` and the connection is closed. |
| `body_preview_bytes` | integer | `2048` | Bytes of the body kept as `body_preview` in the event (0 to 16384). |
| `max_requests_per_connection` | integer | `100` | Keep-alive requests served on one connection. |
| `keep_alive` | boolean | `true` | Allow persistent connections. |

The profile is loaded and checked when the configuration is validated, so a missing
or broken profile is reported by `honeypot config validate`.

## Built-in profiles

| Profile | Level | Imitates |
|---|---|---|
| `nginx-default` | 1 | The default welcome page of the Ubuntu nginx package. Every other path returns nginx's `404 Not Found` page. |
| `wordpress` | 2 | A WordPress site on nginx and PHP. See below. |
| `phpmyadmin` | 2 | The phpMyAdmin login page of Ubuntu 20.04 on nginx and PHP. See below. |
| `router` | 1 | The web interface of a home router behind the Boa web server. Every path asks for HTTP Basic credentials. |
| `api-gateway` | 2 | A JSON API with a login endpoint and token authentication. See below. |

The `wordpress` profile serves these paths:

- `/` and `/index.php` with a home page,
- `/wp-login.php`: a login form; POST submissions are captured and always fail with
  WordPress's error message,
- `/wp-admin/`: redirects to the login page, as WordPress does for anonymous users,
- `/xmlrpc.php`: answers like the real endpoint; credentials in `wp.*` calls and in
  `system.multicall` are captured, and every call fails with an authentication
  fault,
- `/wp-json/` and `/wp-json/wp/v2/users`: REST API index and a user listing,
- `/robots.txt`, `/wp-content/`, `/wp-includes/`.

Variables: `site_title`, `site_tagline`, `site_url`, `wp_version`, `author_name`.

The `phpmyadmin` profile serves the login page at `/`, `/index.php`, `/phpmyadmin/`
and `/phpmyadmin/index.php`. Logins POSTed to either `index.php` are captured and
always fail with "Cannot log in to the MySQL server". `/phpmyadmin` redirects to
`/phpmyadmin/`, and the `setup/` directories are forbidden. Variables: `pma_version`,
`token`.

The `router` profile has no pages (the [`device-web` honeypot](device-web.md) has): every request is answered with `401` and
`WWW-Authenticate: Basic realm="Broadband Router"`, the way many routers and IP
cameras protect their whole interface. Credentials sent in the `Authorization`
header are captured.

The `api-gateway` profile answers in JSON:

- `/`: the API name and version, pointing to `/openapi.json`,
- `/health`: `{"status":"UP"}`,
- `/openapi.json`: an OpenAPI 3.0 document listing login, user, order and admin
  endpoints,
- `POST /api/v1/auth/login`: JSON credentials are captured and refused with `401`,
- any other path under `/api/`: `401` with `WWW-Authenticate: Bearer`,
- other paths: a JSON `404`.

Variables: `api_title`, `api_version`.

## Request handling

- **Parsing** uses h11, a strict HTTP/1.1 parser. Malformed requests get `400` and a
  `protocol.violation` event with a preview of the raw bytes, for example TLS sent to
  a plain-HTTP port. A connection closed in the middle of a request is recorded as
  `incomplete_request`. A connection that sends nothing is not a violation.
- **Keep-alive and pipelining** work as in HTTP/1.1. HTTP/1.0 connections close
  after one response. `Expect: 100-continue` is honoured.
- **Paths** are percent-decoded and dot segments resolved, as a web server would.
  Paths that climb above the document root, or that contain NUL, get `400`. Routes
  are matched on the normalised path. Attack detection looks at the raw request.
- **HEAD** returns the headers of the matching GET route without a body.
- **Methods:** a path that exists but does not accept the method returns `405`.
  `CONNECT` and `OPTIONS *` return `400`.
- **Response headers** come in a fixed order, as a real server would send them:
  1. `Server`
  2. `Date`
  3. `Content-Type`
  4. `Content-Length`
  5. `Connection`
  6. route headers
  7. profile headers

## Credential capture

| Source | Event `method` | Trigger |
|---|---|---|
| HTML form | `form` | POST to a route with `login: {kind: form}`. Both URL-encoded and multipart bodies are parsed. |
| JSON | `json` | POST to a route with `login: {kind: json}`. The fields are read from the top level of a JSON object; numbers and booleans are recorded as their JSON text. |
| XML-RPC | `xmlrpc` | POST to a route with `login: {kind: xmlrpc}`. Calls taking credentials, including inside `system.multicall`. Documents with a DOCTYPE or entity declarations are ignored. |
| HTTP Basic | `http-basic` | Any request with a valid `Authorization: Basic` header. |

Passwords are recorded in clear text in the `authentication.attempt` event. Protect
captured data accordingly.

## Upload recording

Files in `multipart/form-data` bodies, and request bodies sent with `PUT`, produce
`file.uploaded` events with:

- the file name,
- the size,
- the SHA-256 hash,
- the content type,
- whether the body was truncated at `max_body_bytes`.

Uploaded content is kept only by the [malware collection](../malware-collection.md). Uploads
are also classified, see `upload-*` below.

## Detection rules

Every request is broken into segments:

- the path,
- each query parameter,
- each form field,
- each header value,
- each cookie,
- the raw body.

Values are percent-decoded up to three times to expose double encoding. The rules
below are applied to each segment. Each match produces one `exploit.attempt` event.
The event names the rule, its confidence, the location (such as `query:id` or
`header:user-agent`) and an excerpt of the evidence. Each rule reports at most once
per location, and a request yields at most 25 findings.

| Rule | Category | Confidence |
|---|---|---|
| `sqli-union-select` | sql_injection | high |
| `sqli-quoted-tautology` | sql_injection | high |
| `sqli-numeric-tautology` | sql_injection | medium |
| `sqli-comment-terminator` | sql_injection | low |
| `sqli-time-delay` | sql_injection | high |
| `sqli-schema-probe` | sql_injection | medium |
| `sqli-stacked-query` | sql_injection | medium |
| `sqli-error-based` | sql_injection | medium |
| `sqli-file-or-command` | sql_injection | high |
| `xss-script-tag` | cross_site_scripting | high |
| `xss-event-handler` | cross_site_scripting | medium |
| `xss-script-uri` | cross_site_scripting | medium |
| `xss-embedded-content` | cross_site_scripting | medium |
| `xss-script-sink` | cross_site_scripting | low |
| `traversal-dot-segment` | directory_traversal | medium |
| `traversal-encoded` | directory_traversal | high |
| `lfi-unix-file` | local_file_inclusion | high |
| `lfi-windows-file` | local_file_inclusion | high |
| `lfi-stream-wrapper` | local_file_inclusion | high |
| `rfi-remote-script` | remote_file_inclusion | medium |
| `ssrf-cloud-metadata` | server_side_request_forgery | high |
| `ssrf-internal-url` | server_side_request_forgery | medium |
| `ssrf-uncommon-scheme` | server_side_request_forgery | medium |
| `cmdi-chained-command` | command_injection | medium |
| `cmdi-download-execute` | command_injection | high |
| `cmdi-shellshock` | command_injection | high |
| `ssti-arithmetic-probe` | template_injection | medium |
| `ssti-object-traversal` | template_injection | high |
| `expression-ognl` | expression_injection | high |
| `expression-spring` | expression_injection | high |
| `xxe-external-entity` | xml_external_entity | high |
| `deser-java-object` | deserialization | high |
| `deser-java-binary` | deserialization | high |
| `deser-php-object` | deserialization | high |
| `deser-dotnet-gadget` | deserialization | high |
| `deser-yaml-tag` | deserialization | high |
| `jndi-lookup` | jndi_injection | high |
| `authbypass-path-parameter` | authentication_bypass | medium |
| `authbypass-url-override-header` | authentication_bypass | medium |
| `authbypass-spoofed-client-ip` | authentication_bypass | low |
| `upload-server-config` | file_upload_abuse | high |
| `upload-double-extension` | file_upload_abuse | high |
| `upload-executable-extension` | file_upload_abuse | high |
| `upload-script-content` | file_upload_abuse | high |

`jndi-lookup` removes the nested-lookup obfuscation commonly used to evade Log4Shell
filters, for example `${${lower:j}ndi:...}`, before matching.

### Reconnaissance

These produce `service.enumerated` events:

| Rule | Category | Matches requests for |
|---|---|---|
| `enum-secrets-file` | sensitive_file | Files that hold credentials, such as `.env` or `wp-config.php` backups |
| `enum-source-control` | source_control | `.git`, `.svn`, `.hg` metadata |
| `enum-backup-file` | backup_file | Backups, dumps and archives |
| `enum-diagnostics` | diagnostic_endpoint | Debug and status endpoints |
| `enum-admin-interface` | admin_interface | Common administration panels |
| `enum-vulnerable-endpoint` | vulnerable_endpoint | Paths of well-known vulnerable software |
| `proxy-absolute-target` | proxy_probe | Requests with an absolute URL as the target |
| `proxy-connect` | proxy_probe | `CONNECT` requests |

### Tool identification

`request.received` events get a `tool:<name>` tag when the `User-Agent` matches one
of these tools:

- scanners: sqlmap, Nikto, Nmap, masscan, zgrab, Nuclei, gobuster, DirBuster, ffuf,
  wfuzz, WPScan, WhatWeb, Acunetix, Nessus, OpenVAS, Hydra, Censys,
- HTTP clients: curl, Wget, python-requests, urllib, Go's HTTP client, libwww-perl.

A request without a `User-Agent` is tagged `user-agent:missing`.

## Writing a profile

A profile is a directory with a `profile.yaml` file and the response files it refers
to:

```yaml
name: intranet                      # lowercase letters, digits and dashes
description: Internal portal login page
interaction_level: 2                # 1 or 2
server: Apache/2.4.41 (Ubuntu)      # Server header; empty to omit it
headers:                            # added to every response
  X-Frame-Options: SAMEORIGIN
variables:                          # defaults; override them in settings.variables
  company: Example Corp
error_page: error.html              # template for 4xx/5xx; uses {{ status }} and {{ reason }}
not_found:                          # optional custom 404 response
  status: 404
  body_file: not-found.html
routes:
  - path: /
    body_file: index.html
  - path: /login
    methods: [GET]
    body_file: login.html
  - path: /login
    methods: [POST]
    body_file: login-failed.html
    login:
      kind: form                    # form, json or xmlrpc
      username_field: user
      password_field: pass
  - path: /static/
    match: prefix                   # exact (default) or prefix; the longest prefix wins
    status: 403
    body: Forbidden
    content_type: text/plain
```

Rules:

- **Route matching.** Routes match on the path only, not the query. One path may have
  several routes with different `methods`. A route that allows `GET` also answers
  `HEAD`.
- **Bodies.**
  - A body comes from `body` (inline) or `body_file` (a file in the profile
    directory), not both.
  - File names may not contain path separators. Symbolic links that point outside the
    directory are refused.
  - Each file is limited to 1 MiB.
- **Variables.**
  - `{{ name }}` placeholders are replaced with variables when the profile loads.
  - Values are escaped for the response's content type: HTML escaping for HTML and
    XML, JSON string escaping for JSON.
  - `{{ server }}` is always available.
  - An unknown placeholder is an error.
- **Headers.** `Content-Type`, `Content-Length`, `Date`, `Server`, `Connection` and
  `Transfer-Encoding` are set automatically and cannot be configured. Header values
  cannot contain control characters.
- **Status codes** must be 200 to 599. `204` and `304` are not supported.

Use a custom profile with `settings.profile_path`, and check it with
`honeypot config validate`.

## Limitations

- HTTP/2 and HTTP/3 are not supported.
- Chunked request bodies are read as normal. Responses are never chunked.
- Responses are static per route. There is no state between requests, such as
  cookies or sessions that change the responses.
- Detection is signature-based and looks at one request at a time.
