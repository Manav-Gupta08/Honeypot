# Docker honeypot

The `docker` plugin is a Docker engine whose remote API is open to anyone on port 2375, a
mistake that worms and miners look for all the time. Clients list, create and start
containers, run commands in them and build images. No container ever starts: the commands
run in the [simulated shell](../simulated-system.md), and a container that breaks out
reaches the files of a second simulated machine.

| Property | Value |
|---|---|
| Plugin id | `docker` |
| Protocol | `docker` (HTTP/1.1) over TCP, default port 2375 |
| Interaction levels | 3 (simulated system) |
| Outbound network | none |
| Events | `request.received`, `command.executed`, `authentication.attempt`, `file.uploaded`, `file.downloaded`, `exploit.attempt`, `service.enumerated`, `canary.triggered`, `protocol.violation`, plus the session and connection events |

```yaml
- plugin: docker
  listen:
    - {host: 0.0.0.0, port: 2375}
```

The honeypot does not use Docker, and never needs the socket of a real engine. Do not mount
that socket into its container.

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `version` | string | `27.5.1` | Version of the engine. |
| `api_version` | string | `"1.47"` | Version of the API. |
| `build_age_days` | number | `200.0` | Age of the reported build when the honeypot starts (0 to 3650). |
| `containers` | mapping | see below | Containers that already run, at most 32. |
| `max_containers` | integer | `8` | Most containers one source address may have created at a time (1 to 100). |
| `system_profile` | string | `ubuntu-server` | [System profile](../simulated-system.md) of the machine below the containers. |
| `system_profile_path` | path | none | A profile of your own, instead of `system_profile`. |
| `filesystem_quota_bytes` | integer | `1048576` | Most bytes one source address may write to the machine and its containers together (up to 268435456). The descriptions of its containers count as well. |
| `max_new_files` | integer | `1000` | Most files one source address may create on the machine and in its containers together (up to 100000). |
| `max_tracked_sources` | integer | `32` | Source addresses whose changes are remembered (1 to 10000). The least recently seen one is forgotten first. |
| `max_header_bytes` | integer | `32768` | Largest request head (1024 to 262144). |
| `max_body_bytes` | integer | `1048576` | Largest request body read (1024 to 16777216). A larger one is refused. |
| `body_preview_bytes` | integer | `4096` | Body bytes kept in `request.received` events (up to 16384). |
| `max_requests_per_connection` | integer | `100` | Requests served on one connection (1 to 10000). |
| `keep_alive` | boolean | `true` | Keep connections open between requests. |

### Containers

```yaml
settings:
  containers:
    shop:
      image: registry.example.com/shop:4.2
      command: [node, server.js]
      environment:
        - NODE_ENV=production
        - DB_PASSWORD={{ password }}
```

| Key | Type | Default | Description |
|---|---|---|---|
| `image` | string | required | Name of the image. |
| `command` | list | `[]` | The command and its arguments. |
| `environment` | list | `[]` | Variables as `NAME=value`. |

Variables may contain the placeholders `{{ password }}`, `{{ access_key_id }}` and
`{{ secret_access_key }}`, which are filled with credentials made for each source address.
They are [canary tokens](../canary-tokens.md) named `docker-password` and
`docker-aws-key`, and the [S3 honeypot](s3.md) accepts the access key.

By default `web` (nginx), `webapp` and `db` (PostgreSQL) run, and the last two have such
variables.

## Behaviour

- **Containers.** Creating, starting, stopping, pausing, renaming, inspecting and deleting,
  logs, processes, and waiting for the end. Changes last for the source address and nobody
  else sees them.
- **Commands.** The command of a container runs in the simulated shell when the container
  starts, and `docker exec` and `docker attach` work with and without a terminal. A command
  that ends quickly ends the container. One that would run for long, such as `sleep
  infinity` or `tail -f`, leaves it running, and so does a program the honeypot
  does not know, unless the image is a plain operating system.
- **Images.** Any image can be pulled. Nothing is downloaded: only the name is remembered.
  Images whose name says `alpine`, `busybox` or `docker` look like Alpine Linux inside and
  all others like Debian.
- **Builds.** The steps of a Dockerfile are read and its `RUN` commands run in the simulated
  shell. The result is an image without content of its own.
- **Files.** `docker cp` works in both directions.
- **The machine below.** What a container mounts from its host are the files of the
  simulated machine, shared by all containers of the source address. `chroot` into them,
  `nsenter` into process 1 with the namespaces of the host, and mounting the disk of the
  host from a privileged container all lead there. An attacker who adds a cron job or an SSH
  key on the "host" finds it there again.
- **Refused.** Making the engine part of a swarm, searching a registry, pushing images, and
  logging in to a registry.

### Limitations

- Builds with BuildKit, the default of current `docker build` commands, are not supported.
  The older kind is used with `DOCKER_BUILDKIT=0` and by most programs that speak the API
  themselves.
- `docker events` returns at once, and `docker stats` shows made-up numbers once.
- Networks and volumes are only names. Published ports are not opened, and containers
  cannot reach each other.
- A container cannot use the engine through a mounted Docker socket: the socket is an empty
  file.
- The API is served without TLS. For port 2376, set [`tls`](../configuration.md#listen) for
  the listener. Client certificates are not requested.

## Events

Commands are recorded as `command.executed`, with the [command
tags](../simulated-system.md#command-tags). `container-escape` marks the ones that leave a
container. Credentials for a registry, which some clients send along with a pull, are
recorded as `authentication.attempt` with the method `docker-registry` and the registry as
`target`.

Files that a client copies into a container or sends as part of a build are recorded as
`file.uploaded`, at most 20 per archive. An archive that cannot be read, or an image that is
loaded, is recorded as one file. `file.downloaded` describes the archive that the client
gets, so its size and hash are not those of the files in it. Files that commands in a
container write are recorded as well, see [files that commands
write](../simulated-system.md#files-that-commands-write).

| Rule id | Event | Meaning |
|---|---|---|
| `docker-container-create` | `exploit.attempt`, category `container_deployment`, confidence medium | Created a container |
| `docker-exec` | `exploit.attempt`, category `container_deployment`, confidence medium | Prepared a command in a container |
| `docker-image-pull` | `exploit.attempt`, category `container_deployment`, confidence low | Pulled an image |
| `docker-image-build` | `exploit.attempt`, category `container_deployment`, confidence medium | Built an image, or named an address to build it from |
| `docker-image-load` | `exploit.attempt`, category `container_deployment`, confidence medium | Uploaded an image |
| `docker-container-disruption` | `exploit.attempt`, category `service_disruption`, confidence medium | Stopped, paused or deleted a container that was there before |
| `docker-swarm-change` | `exploit.attempt`, category `persistence`, confidence high | Tried to make the engine part of a swarm |
| `docker-version` | `service.enumerated`, category `container_enumeration` | Asked for the version |
| `docker-info` | `service.enumerated`, category `container_enumeration` | Read the description of the host |
| `docker-list-containers` | `service.enumerated`, category `container_enumeration` | Listed the containers |
| `docker-list-images` | `service.enumerated`, category `container_enumeration` | Listed the images |
| `docker-inspect-container` | `service.enumerated`, category `container_enumeration` | Read the configuration of a container |
| `docker-container-logs` | `service.enumerated`, category `container_enumeration` | Read the output of a container |
| `docker-swarm` | `service.enumerated`, category `container_enumeration` | Asked for the services, nodes or secrets of a swarm |

### Container rules

These rules judge the containers and commands themselves. The [Kubernetes
honeypot](kubernetes.md) uses them too.

| Rule id | Category and confidence | Recognises |
|---|---|---|
| `container-engine-socket` | `container_escape`, high | The socket of the container engine is mounted |
| `container-host-mount` | `container_escape`, high | System directories of the host are mounted, such as `/`, `/etc` or `/root` |
| `container-privileged` | `container_escape`, medium | A privileged container |
| `container-host-namespace` | `container_escape`, medium | The process, network or IPC namespace of the host is shared |
| `container-capability` | `container_escape`, medium | A capability that allows leaving the container, such as `SYS_ADMIN` |
| `container-escape-command` | `container_escape`, high | A command that leaves the container: `nsenter`, `chroot`, mounting a disk, `release_agent` |
| `container-cryptominer` | `cryptomining`, high | The name of a miner or the address of a mining pool in an image, command or variable |
| `container-download-command` | `command_injection`, medium | A command that downloads a file |

The [web attack rules](http.md) apply to the address and headers of requests, except those
for downloads and system files, but not to their bodies.

## Client compatibility

The Docker command-line client and the Python library `docker` work, including `docker run
-it`, `exec`, `cp`, `logs` and `wait`.

## Safety

- Commands never reach a real shell, and nothing is downloaded or executed.
- Everything is kept in memory, except for files that the [malware
  collection](../malware-collection.md) stores if it is enabled. What a source address may
  keep there is limited by the quotas above, 64 images, 100 remembered commands, 32
  networks, 64 volumes and 64 KiB of output for each container.
