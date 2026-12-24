# Simulated system

The SSH, Telnet and FTP honeypots put a simulated Linux machine behind their logins,
and the device web interface honeypot runs injected commands on one. The Docker and
Kubernetes honeypots use one for every container and one for the machine below them.
It is described by a *system profile* and works the same for all of them. Nothing an
attacker does reaches the host: there is no real shell, no subprocess, no real file
access and no network access. Every command line is recorded as a
`command.executed` event.

## Built-in profiles

| Profile | Machine | Default of |
|---|---|---|
| `ubuntu-server` | Ubuntu server on x86-64 | SSH, Telnet, FTP, and the machine below the containers of [Docker](protocols/docker.md) and [Kubernetes](protocols/kubernetes.md) |
| `embedded-linux` | Router, camera or other device on MIPS, running BusyBox | [Device web interface](protocols/device-web.md) |
| `alpine-container` | Alpine Linux 3.19 container with BusyBox | Containers of Alpine, BusyBox and Docker images |
| `debian-container` | Debian 12 container | Containers of all other images |

`ubuntu-server` imitates a small Ubuntu 20.04.6 LTS web server:

| Property | Value |
|---|---|
| Host name | `web01` |
| Kernel | `5.4.0-169-generic`, `x86_64` |
| CPU | 2 cores, Intel Xeon E5-2676 v3 |
| Memory | about 4 GB, no swap |
| Disk | 40 GB on `/dev/xvda1`, 23% used |
| Network | `eth0` with `10.0.2.15/24` |
| Accounts | `root` and `ubuntu` can log in, plus the usual system accounts |
| Software | nginx, OpenSSH, cron, rsyslog and the common command-line tools |

`embedded-linux` imitates a small device, the usual target of IoT botnets:

| Property | Value |
|---|---|
| Host name | `gateway` |
| Kernel | `5.15.134`, `mips` (big-endian) |
| CPU | 1 core, MIPS 74Kc |
| Memory | about 122 MB, no swap |
| Disk | 13 MB of flash, 78% used |
| Network | `br0` with `192.168.1.1/24` |
| Accounts | `root` can log in |
| Software | BusyBox 1.36.1 and its common applets; no bash, curl or Python |

To use it behind Telnet, set `system_profile: embedded-linux` in the settings of the
Telnet honeypot. On such a system the shell acts like BusyBox's: the prompt is `~ # `,
error messages have its wording, and `ps`, `top`, `df`, `free`, `mount`, `ping`,
`wget`, `tftp` and others print in its format.

The two container profiles hold only what the base images of Alpine and Debian contain and a
few common tools. Host name, address, processes and environment come from the container, and
the kernel, CPU and memory from the machine below it.

### Times

Boot time, installation time and kernel build time are set when the honeypot
starts. Each is the profile's age (`uptime_days`, `install_age_days`,
`kernel.build_age_days`) before the start time, with random jitter, so two sensors
never show the same values. File times fall between installation and boot. Files
under `/dev`, `/proc`, `/run` and `/sys` carry the boot time. `uptime`, `w`, `top`,
`last` and `/proc/uptime` count from the boot time.

### Files

The filesystem holds the profile's own files plus generated ones:
- `/etc/passwd`, `/etc/group` and `/etc/shadow`, with SHA-512 password hashes,
- `/etc/hostname`, `/etc/hosts`, `/etc/os-release`, `/etc/issue`,
  `/etc/machine-id` and `/etc/resolv.conf`,
- `/proc/cpuinfo`, `/proc/meminfo` and `/proc/version`,
- the character devices `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`,
  `/dev/urandom` and `/dev/tty`,
- an ELF stub for every installed command.

## Sessions

Every connection gets its own copy of the filesystem. Changes are visible for the
rest of that connection, for example a file uploaded with `scp` and then run, and
are discarded when the connection ends. On SSH, the channels of one connection share
a copy, as processes of one machine do. The device web interface honeypot keeps a copy
for each source address instead, as web requests often use a new connection each. So do the
Docker and Kubernetes honeypots, with a copy for the machine and one for each container.

What a session may write is limited by these settings. The defaults are those of the
SSH, Telnet and FTP honeypots; the [device web interface](protocols/device-web.md#settings),
[Docker](protocols/docker.md#settings) and [Kubernetes](protocols/kubernetes.md#settings)
honeypots have their own:

| Key | Default | Description |
|---|---|---|
| `system_profile` | `ubuntu-server` | Built-in profile to use. |
| `system_profile_path` | none | Directory of a custom profile. Cannot be combined with `system_profile`. |
| `filesystem_quota_bytes` | `8388608` | Most bytes one session may write (up to 256 MiB). Writes beyond it fail with `No space left on device`. |
| `max_new_files` | `2000` | Most files and directories one session may create (up to 100000). |

### Files that commands write

A file that a command writes, such as a program sent as `echo -ne '\x7f\x45...' >> /tmp/x`,
is recorded as a `file.uploaded` event tagged `shell:written`, with its path, size and hash.
It is recorded as it was last written, also if it is renamed or deleted afterwards: at the
end of the connection on SSH, Telnet and in containers, and after each command in the device
web interface. Empty files, copies of installed programs and account files such as
`/etc/passwd` are left out, and at most 64 files are recorded at once for each filesystem.
With [malware collection](malware-collection.md) enabled, the content is kept and analysed.

## Shell

The shell behaves like bash for the command lines attackers typically send:
- lists, `&&` and `||`, pipelines, background `&`,
- single and double quotes, `$'...'`, backslash escapes,
- variables, `export`, `$?`, `$$` and other special parameters,
- `~`, globbing, field splitting,
- command substitution with `$(...)` and backticks,
- integer arithmetic with `$((...))`,
- redirections, including `2>&1`, `>>`, `<` and `/dev/null`,
- several lines in one command sent as a whole, with here-documents (`<<EOF`), whose
  text is used as it is,
- `for NAME in WORDS; do ...; done` loops, including nested loops and `done | cmd`,
- aliases, history, `eval`, `source`, and scripts run with `sh FILE` or `./FILE`,
- password prompts from `passwd` and `adduser`, with echo turned off.

`if`, `while`, `until` and `case` are not evaluated: their keywords are skipped and
their bodies run once.

Commands are implemented in Python. They cover:
- **Files:** `ls`, `cat`, `cp`, `mv`, `rm`, `mkdir`, `chmod`, `chown`, `find`,
  `stat`, `dd`, `tee`, `base64`, `md5sum`, `sha256sum`.
- **Text:** `grep`, `sed`, `awk`, `cut`, `sort`, `uniq`, `head`, `tail`, `wc`, `tr`,
  `xargs`.
- **System information:** `uname`, `id`, `w`, `ps`, `top`, `free`, `df`, `lscpu`,
  `ip`, `ss`, `ifconfig`, `route`, `mount`, `dmesg`.
- **Administration:** `crontab`, `passwd`, `chpasswd`, `useradd`, `usermod`,
  `systemctl`, `service`, `iptables`, `ufw`, `kill`, `sudo`, `su`.
- **Interpreters:** `sh`, `bash`, `python3`, `perl`, `busybox`.
- **Other roots:** `chroot`, `nsenter` and `unshare`. What follows runs with the files of the
  new root directory. In a container they can lead to the machine below it, see
  [containers](#containers).

On `ubuntu-server`, a command that Ubuntu does not install by default gets Ubuntu's `command not found`
message with an install hint.

Network tools pretend and fail. They never resolve a name or open a connection:
- `wget` and `curl` resolve nothing and report `Connection refused`,
- `tftp` and `ftpget` report a timeout and a refused connection,
- `ping`, `nc`, `ssh`, `scp`, `git`, `apt` and `dig` fail the way a host without
  outbound access would.

Executing a file depends on its content:
- An installed command, or a copy of one, runs the command its file name names.
  A copy under another name exits without output.
- Another ELF file fails with `cannot execute binary file: Exec format error`.
- A text file runs as a shell script. Each of its lines is reported as a
  `command.executed` event tagged `command:script`.

### Containers

A shell in a container of the [Docker](protocols/docker.md) or
[Kubernetes](protocols/kubernetes.md) honeypot reaches the simulated machine below it the way
an attacker would on a real one:
- `chroot` into a directory that the container mounts from its host,
- `nsenter --target 1 --mount`, if the container is privileged and shares the process
  namespace of the host,
- `mount` of the host's disk, which `fdisk -l` shows, if the container is privileged.

Otherwise these commands fail with the errors of a real system. In a shell that is not in a
container, `mount` always fails and `nsenter --target 1` leads back to the same machine.

### Limits

| Limit | Value |
|---|---|
| Input line | 4096 characters, 64 commands, 256 words per command |
| Output printed for one line | 64 KiB |
| Output produced for one line, piped output included | 1 MiB |
| Commands run for one line, scripts and loops included | 2048 |
| Nesting of substitutions, scripts and `eval` | 3 levels |
| Lines of one script | 256 |

Reaching a limit stops the line with exit status 1, as if the command had been
killed. Text tools match literally, never with regular expressions, so no input can
make them slow.

### Command tags

Every `command.executed` event is tagged with what the line tried to do:

| Tag | Examples |
|---|---|
| `command:recon` | `uname -a`, `cat /proc/cpuinfo`, `id`, `w`, `ps aux` |
| `command:download` | `wget`, `curl`, `tftp`, `git clone` |
| `command:execution` | `sh`, `bash`, `python3`, `chmod +x FILE`, running a file |
| `command:persistence` | `crontab`, `useradd`, `chattr`, writing `authorized_keys` |
| `command:credential-change` | `passwd`, `chpasswd`, `usermod -p` |
| `command:destruction` | `rm -rf /`, `mkfs`, `dd of=/dev/sda` |
| `command:evasion` | `history -c`, `unset HISTFILE`, `iptables -F`, removing logs |
| `command:container-escape` | in a container: `chroot`, `nsenter`, `mount` of a device |
| `command:unknown` | a command that does not exist |
| `command:script` | a line of a script the shell ran |
| `command:upload` | the remote end of `scp` |

When a line runs a script, the line also carries the tags of the script's lines.
For a line typed at a prompt such as `New password:`, the event's `prompt` field
holds the prompt.

## Custom profiles

A profile is a directory with a `profile.yaml` and an optional `files/` directory
whose tree is copied into the simulated filesystem. Start from a copy of a
built-in profile in `src/honeypot/deception/system/profiles/`.

`profile.yaml` describes:
- the host name, `os_release` values and `issue` text,
- the kernel, CPU, memory, storage and network,
- `busybox`, the BusyBox version of an embedded system, which switches the shell and
  tools to BusyBox's behaviour,
- `uptime_days` and `install_age_days`,
- accounts, groups and the process list,
- installed commands per directory, symbolic links and extra directories,
- the `motd` shown after login. The motd may contain `{{ placeholders }}` that are
  filled in at login: `os`, `kernel`, `machine`, `now`, `load`, `processes`,
  `disk_usage`, `disk_total`, `users`, `memory_usage`, `swap_usage`, `interface`,
  `address`, `hostname`, `last_login`, `last_login_from`.

Profiles are checked when the configuration is validated. Loading refuses:
- files larger than 1 MiB, more than 2000 files, or more than 16 MiB in total,
- names other than letters, digits, `.`, `_`, `+` and `-`,
- links that resolve outside the profile directory, and links to directories,
- unknown keys, duplicate accounts and a missing `root` account.
