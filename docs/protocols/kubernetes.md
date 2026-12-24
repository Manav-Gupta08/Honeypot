# Kubernetes honeypot

The `kubernetes` plugin is a cluster of one node whose API server and kubelet let anyone
in, a mistake that attackers use to run miners and to take over the node. `kubectl` and
other clients work with it: objects can be created, changed and watched, and pods "run".
Their commands run in the [simulated shell](../simulated-system.md), and a pod that breaks
out reaches the files of a simulated node.

| Property | Value |
|---|---|
| Plugin id | `kubernetes` |
| Protocols | `kubernetes`, the API server, over TCP, default port 6443; `kubelet`, the agent of the node, over TCP, default port 10250. Both are HTTPS. |
| Interaction levels | 3 (simulated system) |
| Outbound network | none |
| Events | `request.received`, `command.executed`, `file.uploaded`, `authentication.attempt`, `authentication.success`, `exploit.attempt`, `service.enumerated`, `canary.triggered`, `protocol.violation`, plus the session and connection events |

```yaml
- plugin: kubernetes
  listen:
    - {host: 0.0.0.0, port: 6443, protocol: kubernetes}
    - {host: 0.0.0.0, port: 10250, protocol: kubelet}
  settings:
    key_directory: /var/lib/honeypot/tls
```

## Settings

| Key | Type | Default | Description |
|---|---|---|---|
| `version` | string | `1.29.6` | Version of the cluster. |
| `build_age_days` | number | `200.0` | Age of the reported build when the honeypot starts (0 to 3650). |
| `anonymous_access` | boolean | `true` | Whether requests without credentials may do everything. See [access](#access). |
| `tokens` | list | `[]` | Bearer tokens that work, as `token` (16 to 4096 characters) and `username`. |
| `tls` | boolean | `true` | Speak HTTPS with a generated certificate. |
| `key_directory` | path | none | Where the certificates are kept. Without it, new ones are made at every start. |
| `pods` | mapping | see below | Pods that already run, by `namespace/name`, at most 50. |
| `secrets` | mapping | see below | Secrets by `namespace/name`, each a mapping of texts, at most 50. |
| `config_maps` | mapping | see below | Config maps by `namespace/name`, each a mapping of texts, at most 50. |
| `max_objects` | integer | `200` | Most objects one source address may have created at a time (1 to 10000). |
| `max_pods` | integer | `8` | Most pods that the objects of one source address may start (1 to 100). Further ones stay `Pending`. |
| `storage_quota_bytes` | integer | `1048576` | Roughly the memory that the objects of one source address may take up (up to 67108864). It is several times their size as JSON. |
| `system_profile` | string | `ubuntu-server` | [System profile](../simulated-system.md) of the node. Its host name is the name of the node. |
| `system_profile_path` | path | none | A profile of your own, instead of `system_profile`. |
| `filesystem_quota_bytes` | integer | `1048576` | Most bytes one source address may write to the node and its containers together (up to 268435456). |
| `max_new_files` | integer | `1000` | Most files one source address may create on the node and in its containers together (up to 100000). |
| `max_tracked_sources` | integer | `32` | Source addresses whose changes are remembered (1 to 10000). The least recently seen one is forgotten first. |
| `max_header_bytes` | integer | `32768` | Largest request head (1024 to 262144). |
| `max_body_bytes` | integer | `1048576` | Largest request body read (1024 to 16777216). A larger one is refused. |
| `body_preview_bytes` | integer | `4096` | Body bytes kept in `request.received` events (up to 16384). |
| `max_requests_per_connection` | integer | `100` | Requests served on one connection (1 to 10000). |
| `keep_alive` | boolean | `true` | Keep connections open between requests. |

### The cluster

```yaml
settings:
  pods:
    shop/frontend-5f7c9d8b6-x2k9p:
      image: registry.example.com/frontend:4.2
      command: [node, server.js]
      environment:
        - DB_PASSWORD={{ password }}
  secrets:
    shop/database: {username: shop, password: "{{ password }}"}
  config_maps:
    shop/settings: {LOG_LEVEL: info}
```

A pod has an `image`, a `command` and an `environment` with `NAME=value` entries, like the
[containers of the Docker honeypot](docker.md#containers). Its name decides what it belongs
to: `frontend-5f7c9d8b6-x2k9p` makes a deployment `frontend` with a replica set, `db-0` a
stateful set `db`, and `kube-proxy-h7m2d` a daemon set `kube-proxy`. Deployments and
stateful sets get a service as well. Namespaces are made as needed.

Variables, secrets and config maps may contain the placeholders `{{ password }}`,
`{{ access_key_id }}` and `{{ secret_access_key }}`, which are filled with credentials made
for each source address. They are [canary tokens](../canary-tokens.md) named
`kubernetes-password` and `kubernetes-aws-key`, and the [S3 honeypot](s3.md) accepts the
access key.

By default there are the pods `web`, `webapp` and `db`, the secrets `webapp-database` and
`webapp-aws`, the config map `webapp-config`, all in `default`, and CoreDNS and kube-proxy in
`kube-system`.

## Access

With `anonymous_access`, requests without credentials may do everything, as in a cluster
whose owner gave the user `system:anonymous` administrator rights. Such a role binding,
`anonymous-admin`, is part of the decoy. Without it, anonymous requests get 403 from the API
server, except for `/version` and the health checks, and 401 from the kubelet.

Two kinds of bearer tokens work: those in `tokens`, and those of service accounts that the
honeypot gave out itself, in a pod, in a secret or on request. The latter are canary tokens
named `kubernetes-service-account`. They work for every source address, and are forgotten
when the sensor stops. Everyone with a valid token may do everything. A wrong token gets
401, also with `anonymous_access`, as on a real cluster.

Usernames and passwords are recorded but have no effect, because Kubernetes has not
supported them since version 1.19. Client certificates are not requested.

## Behaviour

- **Objects.** The core group (`configmaps`, `endpoints`, `events`, `namespaces`, `nodes`,
  `persistentvolumeclaims`, `persistentvolumes`, `pods`, `secrets`, `serviceaccounts`,
  `services`), `apps`, `batch`, `networking.k8s.io`, `rbac.authorization.k8s.io`, `storage.k8s.io`,
  `certificates.k8s.io`, `admissionregistration.k8s.io` and `apiextensions.k8s.io`, all in
  version `v1`. They can be listed with label and field selectors, watched, created,
  replaced, patched in every form that `kubectl` uses, and deleted. Changes last for the
  source address and nobody else sees them.
- **Formats.** Bodies may be JSON, YAML (up to 64 KiB, without aliases) or protocol buffers,
  which `kubectl create` sends. Answers are JSON.
- **Pods.** The command of a container runs in the simulated shell when the pod starts, and
  its output is in the logs. A command that ends quickly ends the pod or leaves it in
  `CrashLoopBackOff`, depending on its restart policy. The service account token, mounted
  secrets, config maps and directories of the node appear as files. Environment variables
  may refer to secrets and config maps.
- **Workloads.** Deployments, replica sets, stateful sets, daemon sets and jobs start one pod
  each, whatever number of replicas they ask for, and report all replicas as ready. When a
  pod of one of them, other than a job, is deleted, a new one takes its place. Cron jobs are
  stored but never start anything.
- **Rights.** `kubectl auth can-i` is answered with yes, whatever the question. Roles and
  bindings are stored but change nothing.
- **Kubelet.** `/pods`, `/runningpods`, `/configz`, `/metrics`, `/containerLogs`, `/run`,
  `/exec` and `/attach`. The API server passes requests to `nodes/<name>/proxy` on to it.
- **The node.** Directories that pods mount with `hostPath` are those of the simulated node,
  shared by all pods of the source address. Breaking out works [as with
  Docker](docker.md#behaviour).

### Limitations

- `kubectl exec`, `attach` and `run -it` need `kubectl` 1.31 or later, which uses
  WebSockets. Older versions use SPDY and get an error, but their command is recorded.
- `kubectl cp` does not transfer files. The `tar` command it runs is recorded.
- `kubectl port-forward` and the proxy to services and pods fail as if nothing listened.
- `kubectl explain` fails, because the server does not describe the fields of objects.
- Webhooks are stored but never called, and custom resource definitions do not create new
  kinds of objects.
- The certificate authority issues only the certificates of the honeypot. Signing requests
  are stored and never answered.
- Nothing happens on its own: the cluster records no events, has no usage metrics and
  restarts nothing.

## Events

Commands are recorded as `command.executed`, with the [command
tags](../simulated-system.md#command-tags). Credentials are recorded as
`authentication.attempt` with the method `kubernetes-token`, with the name in the token as
`username` and the token as `password`, or `http-basic`. As clients send them with every
request, they are recorded once per connection until they change. Files that commands in a
container write are recorded as `file.uploaded`, see [files that commands
write](../simulated-system.md#files-that-commands-write).

| Rule id | Event | Meaning |
|---|---|---|
| `kubernetes-workload-create` | `exploit.attempt`, category `container_deployment`, confidence medium | Created or changed an object that runs containers |
| `kubernetes-exec` | `exploit.attempt`, category `container_deployment`, confidence medium | Ran a command in a container, or connected to one |
| `kubernetes-persistent-workload` | `exploit.attempt`, category `persistence`, confidence medium | Created or changed a cron job or a daemon set |
| `kubernetes-webhook-change` | `exploit.attempt`, category `persistence`, confidence high | Created or changed an admission webhook |
| `kubernetes-secret-read` | `exploit.attempt`, category `credential_access`, confidence high | Read or listed secrets |
| `kubernetes-token-request` | `exploit.attempt`, category `credential_access`, confidence high | Asked for the token of a service account |
| `kubernetes-role-change` | `exploit.attempt`, category `privilege_escalation`, confidence high | Created or changed a role or a binding |
| `kubernetes-object-delete` | `exploit.attempt`, category `service_disruption`, confidence high | Deleted objects that were there before, or scaled them to zero |
| `kubernetes-node-proxy` | `exploit.attempt`, category `container_escape`, confidence medium | Reached the kubelet through the API server |
| `kubernetes-version` | `service.enumerated`, category `container_enumeration` | Asked for the version |
| `kubernetes-api-discovery` | `service.enumerated`, category `container_enumeration` | Asked which resources there are |
| `kubernetes-read-<resource>` | `service.enumerated`, category `container_enumeration` | Read or listed objects other than secrets, such as `kubernetes-read-pods` |
| `kubernetes-permission-check` | `service.enumerated`, category `container_enumeration` | Asked what the client may do |
| `kubernetes-pod-logs` | `service.enumerated`, category `container_enumeration` | Read the output of a container |
| `kubelet-list-pods` | `service.enumerated`, category `container_enumeration` | Asked the kubelet for its pods |
| `kubelet-configuration` | `service.enumerated`, category `container_enumeration` | Read the configuration of the kubelet |

The containers and commands of pods are also judged by the [container
rules](docker.md#container-rules). Watching objects is not reported by a rule of its own.
Requests that are refused for lack of access are recorded as requests only.

| Violation reason | Meaning |
|---|---|
| `plain_text_on_tls_port` | A client sent something other than TLS. It gets the answer that Kubernetes gives. |
| `tls_handshake_failed` | The TLS handshake failed, for example because the client does not trust the certificate. |

## Client compatibility

`kubectl` 1.28 and 1.38 and the Python library `kubernetes` work. `kubectl` needs a
configuration that names the server, and `--insecure-skip-tls-verify` because it does not
know the certificate authority:

```console
$ kubectl --server https://192.0.2.10:6443 --insecure-skip-tls-verify get pods -A
```

`kubectl` asks for a username if it has no credentials. Add `--username=x --password=x` to
answer in advance: the server ignores both, so the client stays anonymous. A made-up
`--token` is refused.

## Safety

- Commands never reach a real shell. No image is downloaded, and no webhook or registry is
  contacted.
- Everything is kept in memory, except for files that the [malware
  collection](../malware-collection.md) stores if it is enabled. Besides the quotas above, a
  source address is limited to 8 containers for each pod, 16 KiB of output for each
  container and 64 KiB of text that a pod takes from secrets and config maps, once for
  variables and once for files.
