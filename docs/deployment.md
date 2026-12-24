# Deployment

This guide covers running Honeypot on a network where it will receive hostile
traffic. Read [SECURITY.md](../SECURITY.md) first: the code limits what an attacker
can do inside the process, and the deployment has to limit what the process can do
to everything else.

## Checklist

- [ ] The honeypot runs on a dedicated host, VM or container with no route to
      production systems.
- [ ] It runs as an unprivileged user with no capabilities.
- [ ] The host firewall blocks new outbound connections from the honeypot.
- [ ] Only the decoy ports are reachable from the untrusted network. SSH and other
      management access is restricted to trusted addresses.
- [ ] Event files, the database and the status file are not reachable through any
      decoy service.
- [ ] If malware collection is on, you may keep such files, and the quarantine is out of
      reach of shares, ordinary backups and other users.
- [ ] Captured data has an owner, access controls and a retention period.
- [ ] Threat intelligence, if used, is asked from another machine, and your own addresses
      and domains are listed under `withhold`.
- [ ] `honeypot config validate` passes for the configuration in use.
- [ ] Health checks are monitored.

## Option 1: container (recommended)

`deployment/compose.yaml` runs one sensor with these protections:

| Protection | Setting |
|---|---|
| Unprivileged user | UID 10001 from the image |
| No capabilities | `cap_drop: [ALL]` |
| No privilege escalation | `no-new-privileges:true` |
| Read-only root filesystem | `read_only: true`, with `/tmp` as a small tmpfs |
| Single writable path | the `honeypot-data` volume at `/var/lib/honeypot` |
| Resource limits | 1 CPU, 1 GiB memory, 128 processes, 4096 open files |
| Bounded container logs | 5 files of 10 MiB |
| Health check | `honeypot health` against the engine's status file |

```console
$ docker compose -f deployment/compose.yaml up -d --build
$ docker compose -f deployment/compose.yaml ps
$ docker compose -f deployment/compose.yaml exec honeypot \
    honeypot sessions list --config /etc/honeypot/honeypot.yaml
```

To use your own configuration, mount it read-only over the default one:

```yaml
    volumes:
      - honeypot-data:/var/lib/honeypot
      - ./honeypot.yaml:/etc/honeypot/honeypot.yaml:ro
```

Keep every writable path under `/var/lib/honeypot`. Do not mount the Docker socket
or any host directory other than configuration into the container.

### Malware collection in the container

The image has [malware collection](malware-collection.md) turned off. To use it, set
`collection.enabled` to `true` in your configuration and keep `directory` under
`/var/lib/honeypot`, as `configs/docker.yaml` shows. The volume then holds malware, so give
it the same protection as the rest of the captured data. By default the quarantine takes up
to 1 GiB.

The analysis runs inside the limits of the container. `configs/docker.yaml` therefore lowers
`analysis.memory_mb` to 256. To look at samples:

```console
$ docker compose -f deployment/compose.yaml exec honeypot \
    honeypot samples list -c /etc/honeypot/honeypot.yaml
```

### Published ports

| Host port | Service | Container port |
|---|---|---|
| 21/tcp | FTP | 2121 |
| 22/tcp | SSH | 2222 |
| 23/tcp | Telnet | 2323 |
| 25/tcp | SMTP | 2525 |
| 53/udp, 53/tcp | DNS | 5053 |
| 80/tcp | HTTP | 8080 |
| 102/tcp | S7comm | 10102 |
| 110/tcp | POP3 | 2110 |
| 139/tcp | SMB over NetBIOS | 2139 |
| 143/tcp | IMAP | 2143 |
| 445/tcp | SMB | 2445 |
| 502/tcp | Modbus | 5020 |
| 1883/tcp | MQTT | 1883 |
| 1900/udp | SSDP (UPnP) | 1900 |
| 2375/tcp | Docker | 2375 |
| 3306/tcp | MySQL | 3306 |
| 3389/tcp | RDP | 3389 |
| 5000/tcp | UPnP | 5000 |
| 5432/tcp | PostgreSQL | 5432 |
| 5683/udp | CoAP | 5683 |
| 5900/tcp | VNC | 5900 |
| 6379/tcp | Redis | 6379 |
| 6443/tcp | Kubernetes API server | 6443 |
| 8080/tcp | Device web interface | 8088 |
| 9000/tcp | S3 | 9000 |
| 9200/tcp | Elasticsearch | 9200 |
| 10250/tcp | Kubernetes kubelet | 10250 |
| 27017/tcp | MongoDB | 27017 |
| 30000-30009/tcp | FTP passive data | 30000-30009 |
| 47808/udp | BACnet | 47808 |

The cloud metadata honeypot listens on port 8169 of the container, which is not published.
See [its deployment](protocols/cloud-metadata.md#deployment) for ways to use it.

Before starting the container:
- **Move the host's own SSH server** to another port, such as 2200, and restrict it
  to trusted addresses. Otherwise port 22 cannot be published, or worse, attackers
  reach the real server.
- **Free port 53.** On Ubuntu, `systemd-resolved` listens on `127.0.0.53:53`. Either
  disable its stub listener (`DNSStubListener=no` in `/etc/systemd/resolved.conf`)
  or publish DNS on the public address only, for example `"203.0.113.10:53:5053/udp"`.
- **Check for real Docker and Kubernetes ports.** If the host offers a real engine or cluster
  on 2375, 6443 or 10250, do not run the decoys there.
- **Set the FTP passive address.** The container sees its own address, not the
  host's, so set `passive_address` in the FTP settings to the address clients
  connect to. Without it, logins and commands are recorded but transfers fail.

The SSH host keys are written to `/var/lib/honeypot/ssh-keys` in the volume, and
the TLS certificates of MySQL, PostgreSQL, SMTP, POP3, IMAP, RDP and Kubernetes to
`/var/lib/honeypot/tls`, so they stay the same across restarts and image upgrades. A honeypot whose host key or
certificate changes at every restart is easy to recognise.

The database honeypots keep their decoy data in memory, with a copy per source
address. What sources add is bounded by `max_tracked_sources` times
`storage_quota_bytes`: at most 32 MiB per database honeypot with the defaults. The S3,
Docker and Kubernetes honeypots work the same way, with at most 64 MiB, about 125 MiB and
about 290 MiB. All of them together fit the container's memory limit. Lower
`max_tracked_sources` or the quotas on smaller hosts.

The SMB honeypot keeps the files each connection uploads in memory until the
connection ends. Each connection can add at most `limits.max_bytes_per_session`
(4 MiB by default), so the instance's `max_connections` bounds the total.

The Modbus and S7comm honeypots in the image both use the `water-treatment` device profile,
so they show the same plant. The BACnet honeypot is a building controller, which would be a
device of its own. No real host runs all of these services: publish those that fit the
machine you want to imitate.

Drop the entries of services you do not want to run from both `ports` and the
configuration.

### Blocking outbound traffic from the container

Compose cannot block egress while also publishing ports, so add a host firewall
rule. The compose file puts the container on the fixed subnet `172.30.53.0/24`. This
rule in Docker's `DOCKER-USER` chain drops every new connection that starts from that
subnet. Replies to inbound connections are allowed, because they belong to
established connections:

```console
# iptables -I DOCKER-USER 1 -s 172.30.53.0/24 \
    -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP
```

Check it from inside the container. The command should time out or fail:

```console
$ docker compose -f deployment/compose.yaml exec honeypot \
    python -c "import socket; socket.create_connection(('1.1.1.1', 443), timeout=5)"
```

Make the rule persistent with your distribution's firewall tooling. If you change
the subnet in the compose file, change the rule as well.

## Option 2: directly on a host

Create a dedicated user and install into a directory it cannot modify:

```console
# useradd --system --home-dir /var/lib/honeypot --create-home --shell /usr/sbin/nologin honeypot
# chmod 0750 /var/lib/honeypot
# python3 -m venv /opt/honeypot
# /opt/honeypot/bin/pip install /path/to/honeypot
# install -D -m 0644 configs/honeypot.example.yaml /etc/honeypot/honeypot.yaml
```

Edit `/etc/honeypot/honeypot.yaml` so that every path points under
`/var/lib/honeypot`. Then run it as a systemd service with sandboxing:

```ini
# /etc/systemd/system/honeypot.service
[Unit]
Description=Honeypot sensor
After=network-online.target
Wants=network-online.target

[Service]
User=honeypot
Group=honeypot
ExecStart=/opt/honeypot/bin/honeypot run --config /etc/honeypot/honeypot.yaml
Restart=on-failure
KillSignal=SIGTERM
TimeoutStopSec=30

NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/honeypot
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
# Must be "no" for malware collection: its YARA rules are compiled to machine code.
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native
SystemCallFilter=@system-service
MemoryMax=1G
TasksMax=256
LimitNOFILE=8192

[Install]
WantedBy=multi-user.target
```

```console
# systemctl daemon-reload
# systemctl enable --now honeypot
# journalctl -u honeypot -f
```

### Blocking outbound traffic on a host

With nftables, drop new outbound connections made by the `honeypot` user:

```
table inet honeypot_egress {
  chain output {
    type filter hook output priority filter; policy accept;
    meta skuid "honeypot" ct state established,related accept
    meta skuid "honeypot" oif "lo" accept
    meta skuid "honeypot" drop
  }
}
```

## Analysing on another machine

`honeypot investigations` works on the sensor and connects to nothing by default. [Threat
intelligence](threat-intelligence.md) needs outbound connections, which the sensor should
not have. Do not open its firewall. Copy the database to a machine that attackers cannot
reach and that has Honeypot installed.

A database in use cannot be copied like an ordinary file, because recent events are in a
second one. Let SQLite write a copy:

```console
# sudo -u honeypot /opt/honeypot/bin/python -c "import sqlite3; \
    sqlite3.connect('/var/lib/honeypot/honeypot.db').execute( \
    \"VACUUM INTO '/var/lib/honeypot/copy.db'\")"
```

In the container, run the same with `docker compose exec`, and fetch the file:

```console
$ docker compose -f deployment/compose.yaml exec honeypot \
    python -c "import sqlite3; sqlite3.connect('/var/lib/honeypot/honeypot.db').execute(\"VACUUM INTO '/var/lib/honeypot/copy.db'\")"
$ docker compose -f deployment/compose.yaml cp honeypot:/var/lib/honeypot/copy.db .
```

`VACUUM INTO` does not overwrite a file, so delete the last copy first. Have the other
machine fetch the copy, so that the sensor needs no access to it. The copy holds credentials
and personal data like the original.

On the other machine, a small configuration is enough:

```yaml
telemetry:
  sinks:
    - type: sqlite
      path: copy.db
canary_tokens: []       # the planted tokens of the sensor, so that they are never sent
threat_intelligence:
  withhold: []          # your own domains and public addresses
  providers: []         # the services to use
```

```console
$ honeypot investigations list -c analysis.yaml
```

## Exposing decoy services

- Bind listeners to the address that should receive attack traffic. `0.0.0.0` means
  every IPv4 interface. `::` usually means every IPv6 interface and, depending on
  system settings, IPv4 as well.
- Publish low ports with the container runtime or a firewall redirect. See
  [installation](installation.md#ports-below-1024).
- On cloud providers, attach the decoy to its own security group and allow inbound
  traffic only on the decoy ports.
- If you put a reverse proxy or load balancer in front of the honeypot, the recorded
  source address becomes the proxy's address. Avoid this unless you accept that.

## Monitoring

- With a `health.status_file` configured, `honeypot health --status-file FILE`
  exits with 0 only if the engine is running, every plugin is healthy or degraded,
  and the file was updated within `--max-age` seconds (default 120). Use it in
  container health checks and external monitoring.
- The status file also contains per-plugin metrics: active sessions, accepted and refused
  connections, handler errors, and pipeline counters (accepted, delivered, dropped, failed).
  With malware collection on, `collection` has the numbers of collected, new, stored,
  analysed, failed and dropped files. A growing `dropped` count means the sinks cannot keep
  up or the queue is too small.
- With `logging.format: json`, log lines can be shipped as they are.

## Storage and retention

- The quarantine of the malware collection stops growing at its limits. Set
  `collection.retention_days` to delete old content, or use `honeypot samples delete`.
- JSON Lines files only grow. The sink reopens the file for every batch, so
  `logrotate` with `copytruncate` or `create` works without restarting.
- The SQLite database also grows. To start a new one, stop the sensor and move the
  file (with its `-wal` and `-shm` companions) away.
- The database of threat intelligence keeps a limited number of indicators for each feed,
  but every answer. Delete it to start again; the count of requests is lost with it.
- Back up and expire captured data according to your retention policy. It contains
  credentials and personal data.

## Upgrading

Stop the sensor, install the new version, validate the configuration with the new
version, and start it again. SQLite schema migrations run automatically when the
database is opened for writing. A database created by a newer version is refused
rather than modified.
