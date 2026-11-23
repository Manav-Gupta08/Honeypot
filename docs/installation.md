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

## Container image

```console
$ docker build --tag honeypot:0.1.0 .
$ docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --publish 8080:8080 honeypot:0.1.0
```

The image:

- runs `honeypot run --config /etc/honeypot/honeypot.yaml`,
- serves the WordPress profile on port 8080,
- keeps all state in the `/var/lib/honeypot` volume.

To use your own configuration, mount it over `/etc/honeypot/honeypot.yaml`. Any
other command can be given after the image name, for example
`docker run --rm honeypot:0.1.0 plugins list`.

For a complete hardened setup, use `deployment/compose.yaml` as described in the
[deployment guide](deployment.md).

## Verifying the installation

```console
$ honeypot plugins list
ID    VERSION  CATEGORY  PROTOCOLS      LEVELS  NAME
http  0.1.0    web       http/tcp:8080  1,2     HTTP honeypot
$ honeypot config validate configs/honeypot.example.yaml
configs/honeypot.example.yaml: valid (2 enabled honeypot instance(s))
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
