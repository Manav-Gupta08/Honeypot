# Installation

Honeypot runs on Linux and macOS with Python 3.11 or newer. Linux is the supported
platform for production deployments.

## From source with uv (recommended)

[uv](https://docs.astral.sh/uv/) installs the exact dependency versions from the
lockfile.

```console
$ git clone <repository-url> honeypot
$ cd honeypot
$ uv sync --no-dev
$ uv run honeypot --version
```

`uv sync` creates a virtual environment in `.venv`. Leave out `--no-dev` to also
install the development tools.

## From source with pip

```console
$ git clone <repository-url> honeypot
$ cd honeypot
$ python3 -m venv .venv
$ .venv/bin/pip install .
$ .venv/bin/honeypot --version
```

pip resolves dependencies within the ranges declared in `pyproject.toml` instead of
the locked versions.

The wheels of one dependency, YARA-X, need a Linux with glibc 2.28 or newer, or macOS 14 or
newer. On other systems, pip and uv build it from source, which needs a Rust toolchain.

## Container image

```console
$ docker build --tag honeypot:0.1.0 .
$ docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --publish 8080:8080 --publish 2222:2222 --publish 2323:2323 \
    --publish 2121:2121 --publish 30000-30009:30000-30009 \
    --publish 5053:5053/udp --publish 5053:5053/tcp honeypot:0.1.0
```

The image:

- runs `honeypot run --config /etc/honeypot/honeypot.yaml`,
- serves the WordPress profile on port 8080, SSH on 2222, Telnet on 2323, FTP on
  2121 with passive ports 30000 to 30009, SMTP on 2525, POP3 on 2110, IMAP on 2143,
  SMB on 2445 and 2139, DNS on 5053 over UDP and TCP, and MQTT, RDP, VNC, MySQL,
  PostgreSQL, Redis, Elasticsearch and MongoDB on their standard ports 1883, 3389,
  5900, 3306, 5432, 6379, 9200 and 27017, CoAP on 5683 over UDP,
  UPnP on 1900 over UDP and 5000 over TCP, a router's web interface on 8088,
  Modbus on 5020, S7comm on 10102, BACnet on 47808 over UDP, cloud metadata on 8169, S3 on
  9000, Docker on 2375, and Kubernetes on 6443 with its kubelet on 10250,
- keeps all state in the `/var/lib/honeypot` volume.

To use your own configuration, mount it over `/etc/honeypot/honeypot.yaml`. Any
other command can be given after the image name, for example
`docker run --rm honeypot:0.1.0 plugins list`.

For a complete hardened setup, use `deployment/compose.yaml` as described in the
[deployment guide](deployment.md).

## Verifying the installation

```console
$ honeypot plugins list
ID      VERSION  CATEGORY        PROTOCOLS                   LEVELS  NAME
dns     0.1.0    infrastructure  dns/udp:5053, dns/tcp:5053  2       DNS honeypot
ftp     0.1.0    network         ftp/tcp:2121                2,3     FTP honeypot
http    0.1.0    web             http/tcp:8080               1,2     HTTP honeypot
ssh     0.1.0    network         ssh/tcp:2222                2,3     SSH honeypot
telnet  0.1.0    network         telnet/tcp:2323             2,3     Telnet honeypot
$ honeypot config validate configs/honeypot.example.yaml
configs/honeypot.example.yaml: valid (6 enabled honeypot instance(s))
```

## Ports below 1024

Do not run Honeypot as root to bind ports such as 80 or 443. Listen on an
unprivileged port and forward the low port to it instead:

- With containers, publish the port: `--publish 80:8080`.
- On a host, use a firewall redirect, for example with nftables:

  ```
  table ip nat {
    chain prerouting {
      type nat hook prerouting priority dstnat;
      tcp dport 80 redirect to :8080
    }
  }
  ```
