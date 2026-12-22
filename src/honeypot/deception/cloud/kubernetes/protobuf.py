"""Reading the protocol buffers that Kubernetes clients send instead of JSON.

Newer versions of ``kubectl`` send the objects that they make themselves in this form.
Only the parts of an object that this honeypot uses or shows are read.
"""

import base64
import re
import struct
import time
from typing import Any, Final

MAGIC: Final = b"k8s\x00"
_MAX_VARINT_BYTES = 10

# The fields of each message as ``number``, ``*`` if repeated, ``^`` if the fields of the
# message below belong to this one, ``name`` and ``:type``. Types are s (string), b (boolean),
# i (integer), y (bytes), m and d (maps of strings to strings and to bytes), q (quantity),
# o (integer or string), t (time), or the name of a message.
_FIELDS: Final = """
AggregationRule 1*clusterRoleSelectors:LabelSelector
BoundObjectReference 1kind:s 2apiVersion:s 3name:s 4uid:s
Capabilities 1*add:s 2*drop:s
ClusterRole 1metadata:ObjectMeta 2*rules:PolicyRule 3aggregationRule:AggregationRule
ClusterRoleBinding 1metadata:ObjectMeta 2*subjects:Subject 3roleRef:RoleRef
ConfigMap 1metadata:ObjectMeta 4immutable:b 2data:m 3binaryData:d
ConfigMapEnvSource 1^:LocalObjectReference 2optional:b
ConfigMapKeySelector 1^:LocalObjectReference 2key:s 3optional:b
ConfigMapProjection 1^:LocalObjectReference 2*items:KeyToPath 4optional:b
ConfigMapVolumeSource 1^:LocalObjectReference 2*items:KeyToPath 3defaultMode:i 4optional:b
Container 1name:s 2image:s 3*command:s 4*args:s 5workingDir:s 6*ports:ContainerPort
  19*envFrom:EnvFromSource 7*env:EnvVar 24restartPolicy:s 9*volumeMounts:VolumeMount
  13terminationMessagePath:s 20terminationMessagePolicy:s 14imagePullPolicy:s
  15securityContext:SecurityContext 16stdin:b 17stdinOnce:b 18tty:b
ContainerPort 1name:s 2hostPort:i 3containerPort:i 4protocol:s 5hostIP:s
CronJob 1metadata:ObjectMeta 2spec:CronJobSpec
CronJobSpec 1schedule:s 8timeZone:s 2startingDeadlineSeconds:i 3concurrencyPolicy:s
  4suspend:b 5jobTemplate:JobTemplateSpec 6successfulJobsHistoryLimit:i
  7failedJobsHistoryLimit:i
DaemonSet 1metadata:ObjectMeta 2spec:DaemonSetSpec
DaemonSetSpec 1selector:LabelSelector 2template:PodTemplateSpec
  3updateStrategy:DaemonSetUpdateStrategy 4minReadySeconds:i 6revisionHistoryLimit:i
DaemonSetUpdateStrategy 1type:s 2rollingUpdate:RollingUpdateDaemonSet
DeleteOptions 1gracePeriodSeconds:i 3orphanDependents:b 4propagationPolicy:s 5*dryRun:s
Deployment 1metadata:ObjectMeta 2spec:DeploymentSpec
DeploymentSpec 1replicas:i 2selector:LabelSelector 3template:PodTemplateSpec
  4strategy:DeploymentStrategy 5minReadySeconds:i 6revisionHistoryLimit:i 7paused:b
  9progressDeadlineSeconds:i
DeploymentStrategy 1type:s 2rollingUpdate:RollingUpdateDeployment
DownwardAPIProjection 1*items:DownwardAPIVolumeFile
DownwardAPIVolumeFile 1path:s 2fieldRef:ObjectFieldSelector
  3resourceFieldRef:ResourceFieldSelector 4mode:i
EmptyDirVolumeSource 1medium:s 2sizeLimit:q
EnvFromSource 1prefix:s 2configMapRef:ConfigMapEnvSource 3secretRef:SecretEnvSource
EnvVar 1name:s 2value:s 3valueFrom:EnvVarSource
EnvVarSource 1fieldRef:ObjectFieldSelector 2resourceFieldRef:ResourceFieldSelector
  3configMapKeyRef:ConfigMapKeySelector 4secretKeyRef:SecretKeySelector
HTTPIngressPath 1path:s 3pathType:s 2backend:IngressBackend
HTTPIngressRuleValue 1*paths:HTTPIngressPath
HostAlias 1ip:s 2*hostnames:s
HostPathVolumeSource 1path:s 2type:s
IPBlock 1cidr:s 2*except:s
Ingress 1metadata:ObjectMeta 2spec:IngressSpec
IngressBackend 4service:IngressServiceBackend 3resource:TypedLocalObjectReference
IngressRule 1host:s 2^:IngressRuleValue
IngressRuleValue 1http:HTTPIngressRuleValue
IngressServiceBackend 1name:s 2port:ServiceBackendPort
IngressSpec 4ingressClassName:s 1defaultBackend:IngressBackend 2*tls:IngressTLS
  3*rules:IngressRule
IngressTLS 1*hosts:s 2secretName:s
Job 1metadata:ObjectMeta 2spec:JobSpec
JobSpec 1parallelism:i 2completions:i 3activeDeadlineSeconds:i 7backoffLimit:i
  12backoffLimitPerIndex:i 13maxFailedIndexes:i 4selector:LabelSelector 5manualSelector:b
  6template:PodTemplateSpec 8ttlSecondsAfterFinished:i 9completionMode:s 10suspend:b
  14podReplacementPolicy:s
JobTemplateSpec 1metadata:ObjectMeta 2spec:JobSpec
KeyToPath 1key:s 2path:s 3mode:i
LabelSelector 1matchLabels:m 2*matchExpressions:LabelSelectorRequirement
LabelSelectorRequirement 1key:s 2operator:s 3*values:s
LocalObjectReference 1name:s
NFSVolumeSource 1server:s 2path:s 3readOnly:b
Namespace 1metadata:ObjectMeta 2spec:NamespaceSpec
NamespaceSpec 1*finalizers:s
NetworkPolicy 1metadata:ObjectMeta 2spec:NetworkPolicySpec
NetworkPolicyEgressRule 1*ports:NetworkPolicyPort 2*to:NetworkPolicyPeer
NetworkPolicyIngressRule 1*ports:NetworkPolicyPort 2*from:NetworkPolicyPeer
NetworkPolicyPeer 1podSelector:LabelSelector 2namespaceSelector:LabelSelector
  3ipBlock:IPBlock
NetworkPolicyPort 1protocol:s 2port:o 3endPort:i
NetworkPolicySpec 1podSelector:LabelSelector 2*ingress:NetworkPolicyIngressRule
  3*egress:NetworkPolicyEgressRule 4*policyTypes:s
NonResourceAttributes 1path:s 2verb:s
ObjectFieldSelector 1apiVersion:s 2fieldPath:s
ObjectMeta 1name:s 2generateName:s 3namespace:s 4selfLink:s 5uid:s 6resourceVersion:s
  7generation:i 8creationTimestamp:t 9deletionTimestamp:t 10deletionGracePeriodSeconds:i
  11labels:m 12annotations:m 13*ownerReferences:OwnerReference 14*finalizers:s
ObjectReference 1kind:s 2namespace:s 3name:s 4uid:s 5apiVersion:s 6resourceVersion:s
  7fieldPath:s
OwnerReference 5apiVersion:s 1kind:s 3name:s 4uid:s 6controller:b 7blockOwnerDeletion:b
PersistentVolumeClaimVolumeSource 1claimName:s 2readOnly:b
Pod 1metadata:ObjectMeta 2spec:PodSpec
PodSecurityContext 2runAsUser:i 6runAsGroup:i 3runAsNonRoot:b 4*supplementalGroups:i
  5fsGroup:i 7*sysctls:Sysctl 9fsGroupChangePolicy:s
PodSpec 1*volumes:Volume 20*initContainers:Container 2*containers:Container 3restartPolicy:s
  4terminationGracePeriodSeconds:i 5activeDeadlineSeconds:i 6dnsPolicy:s 7nodeSelector:m
  8serviceAccountName:s 9serviceAccount:s 21automountServiceAccountToken:b 10nodeName:s
  11hostNetwork:b 12hostPID:b 13hostIPC:b 27shareProcessNamespace:b
  14securityContext:PodSecurityContext 15*imagePullSecrets:LocalObjectReference 16hostname:s
  17subdomain:s 19schedulerName:s 22*tolerations:Toleration 23*hostAliases:HostAlias
  24priorityClassName:s 25priority:i 29runtimeClassName:s 30enableServiceLinks:b
  31preemptionPolicy:s 35setHostnameAsFQDN:b 37hostUsers:b
PodTemplateSpec 1metadata:ObjectMeta 2spec:PodSpec
PolicyRule 1*verbs:s 2*apiGroups:s 3*resources:s 4*resourceNames:s 5*nonResourceURLs:s
ProjectedVolumeSource 1*sources:VolumeProjection 2defaultMode:i
ReplicaSet 1metadata:ObjectMeta 2spec:ReplicaSetSpec
ReplicaSetSpec 1replicas:i 4minReadySeconds:i 2selector:LabelSelector
  3template:PodTemplateSpec
ResourceAttributes 1namespace:s 2verb:s 3group:s 4version:s 5resource:s 6subresource:s
  7name:s
ResourceFieldSelector 1containerName:s 2resource:s 3divisor:q
Role 1metadata:ObjectMeta 2*rules:PolicyRule
RoleBinding 1metadata:ObjectMeta 2*subjects:Subject 3roleRef:RoleRef
RoleRef 1apiGroup:s 2kind:s 3name:s
RollingUpdateDaemonSet 1maxUnavailable:o 2maxSurge:o
RollingUpdateDeployment 1maxUnavailable:o 2maxSurge:o
RollingUpdateStatefulSetStrategy 1partition:i 2maxUnavailable:o
Secret 1metadata:ObjectMeta 5immutable:b 2data:d 4stringData:m 3type:s
SecretEnvSource 1^:LocalObjectReference 2optional:b
SecretKeySelector 1^:LocalObjectReference 2key:s 3optional:b
SecretProjection 1^:LocalObjectReference 2*items:KeyToPath 4optional:b
SecretVolumeSource 1secretName:s 2*items:KeyToPath 3defaultMode:i 4optional:b
SecurityContext 1capabilities:Capabilities 2privileged:b 4runAsUser:i 8runAsGroup:i
  5runAsNonRoot:b 6readOnlyRootFilesystem:b 7allowPrivilegeEscalation:b 9procMount:s
SelfSubjectAccessReview 1metadata:ObjectMeta 2spec:SelfSubjectAccessReviewSpec
SelfSubjectAccessReviewSpec 1resourceAttributes:ResourceAttributes
  2nonResourceAttributes:NonResourceAttributes
SelfSubjectReview 1metadata:ObjectMeta
SelfSubjectRulesReview 1metadata:ObjectMeta 2spec:SelfSubjectRulesReviewSpec
SelfSubjectRulesReviewSpec 1namespace:s
Service 1metadata:ObjectMeta 2spec:ServiceSpec
ServiceAccount 1metadata:ObjectMeta 2*secrets:ObjectReference
  3*imagePullSecrets:LocalObjectReference 4automountServiceAccountToken:b
ServiceAccountTokenProjection 1audience:s 2expirationSeconds:i 3path:s
ServiceBackendPort 1name:s 2number:i
ServicePort 1name:s 2protocol:s 6appProtocol:s 3port:i 4targetPort:o 5nodePort:i
ServiceSpec 1*ports:ServicePort 2selector:m 3clusterIP:s 18*clusterIPs:s 4type:s
  5*externalIPs:s 7sessionAffinity:s 8loadBalancerIP:s 9*loadBalancerSourceRanges:s
  10externalName:s 11externalTrafficPolicy:s 12healthCheckNodePort:i
  13publishNotReadyAddresses:b 19*ipFamilies:s 17ipFamilyPolicy:s
  20allocateLoadBalancerNodePorts:b 21loadBalancerClass:s 22internalTrafficPolicy:s
StatefulSet 1metadata:ObjectMeta 2spec:StatefulSetSpec
StatefulSetSpec 1replicas:i 2selector:LabelSelector 3template:PodTemplateSpec 5serviceName:s
  6podManagementPolicy:s 7updateStrategy:StatefulSetUpdateStrategy 8revisionHistoryLimit:i
  9minReadySeconds:i
StatefulSetUpdateStrategy 1type:s 2rollingUpdate:RollingUpdateStatefulSetStrategy
Subject 1kind:s 2apiGroup:s 3name:s 4namespace:s
Sysctl 1name:s 2value:s
TokenRequest 1metadata:ObjectMeta 2spec:TokenRequestSpec
TokenRequestSpec 1*audiences:s 4expirationSeconds:i 3boundObjectRef:BoundObjectReference
TokenReview 1metadata:ObjectMeta 2spec:TokenReviewSpec
TokenReviewSpec 1token:s 2*audiences:s
Toleration 1key:s 2operator:s 3value:s 4effect:s 5tolerationSeconds:i
TypedLocalObjectReference 1apiGroup:s 2kind:s 3name:s
Volume 1name:s 2^:VolumeSource
VolumeMount 1name:s 2readOnly:b 3mountPath:s 4subPath:s 5mountPropagation:s 6subPathExpr:s
VolumeProjection 1secret:SecretProjection 2downwardAPI:DownwardAPIProjection
  3configMap:ConfigMapProjection 4serviceAccountToken:ServiceAccountTokenProjection
VolumeSource 1hostPath:HostPathVolumeSource 2emptyDir:EmptyDirVolumeSource
  6secret:SecretVolumeSource 7nfs:NFSVolumeSource
  10persistentVolumeClaim:PersistentVolumeClaimVolumeSource
  19configMap:ConfigMapVolumeSource 26projected:ProjectedVolumeSource
"""
_FIELD = re.compile(r"([0-9]+)([*]?)([\\^]?)([A-Za-z0-9]*):([A-Za-z]+)")


def _parse_fields() -> dict[str, dict[int, tuple[bool, bool, str, str]]]:
    messages: dict[str, dict[int, tuple[bool, bool, str, str]]] = {}
    current: dict[int, tuple[bool, bool, str, str]] = {}
    for word in _FIELDS.split():
        found = _FIELD.fullmatch(word)
        if found is None:
            current = messages[word] = {}
        else:
            current[int(found[1])] = (bool(found[2]), bool(found[3]), found[4], found[5])
    return messages


_MESSAGES: Final = _parse_fields()


def _varint(data: bytes, position: int) -> tuple[int, int]:
    value = 0
    for index in range(_MAX_VARINT_BYTES):
        if position >= len(data):
            raise ValueError("truncated number")
        byte = data[position]
        position += 1
        value |= (byte & 0x7F) << (7 * index)
        if byte < 0x80:
            return value & 0xFFFF_FFFF_FFFF_FFFF, position
    raise ValueError("number too long")


def _split(data: bytes) -> list[tuple[int, int | bytes]]:
    """The numbers and raw values of the fields of a message."""
    fields: list[tuple[int, int | bytes]] = []
    position = 0
    while position < len(data):
        key, position = _varint(data, position)
        number, wire_type = key >> 3, key & 7
        if wire_type == 0:
            value, position = _varint(data, position)
            fields.append((number, value))
            continue
        if wire_type == 2:
            size, position = _varint(data, position)
        elif wire_type in (1, 5):
            size = 8 if wire_type == 1 else 4
        else:
            raise ValueError("unknown wire type")
        if size > len(data) - position:
            raise ValueError("truncated field")
        fields.append((number, data[position : position + size]))
        position += size
    return fields


def _signed(value: int) -> int:
    return int(struct.unpack(">q", struct.pack(">Q", value))[0])


def _scalar(kind: str, value: int | bytes) -> Any:
    if isinstance(value, int):
        if kind not in ("b", "i"):
            raise ValueError("unexpected number")
        return bool(value) if kind == "b" else _signed(value)
    if kind == "s":
        return value.decode()
    if kind == "y":
        return base64.b64encode(value).decode()
    inner = dict(_split(value))
    if kind == "q":
        return _scalar("s", inner.get(1, b""))
    if kind == "o":
        return _scalar("s", inner.get(3, b"")) if inner.get(1) else _scalar("i", inner.get(2, 0))
    if kind == "t":
        seconds = inner.get(1)
        if not isinstance(seconds, int):
            return None
        try:
            return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(_signed(seconds)))
        except (OverflowError, OSError):
            raise ValueError("time out of range") from None
    raise ValueError("unexpected bytes")


def _message(name: str, data: bytes) -> dict[str, Any]:
    known = _MESSAGES[name]
    result: dict[str, Any] = {}
    for number, value in _split(data):
        if number not in known:
            continue
        repeated, inlined, field, kind = known[number]
        if kind in ("m", "d"):
            if isinstance(value, int):
                raise ValueError("unexpected number")
            entry = dict(_split(value))
            content = _scalar("s" if kind == "m" else "y", entry.get(2, b""))
            result.setdefault(field, {})[_scalar("s", entry.get(1, b""))] = content
            continue
        if kind in _MESSAGES:
            if isinstance(value, int):
                raise ValueError("unexpected number")
            read: Any = _message(kind, value)
        else:
            read = _scalar(kind, value)
        if inlined:
            result.update(read)
        elif repeated:
            result.setdefault(field, []).append(read)
        elif read not in ("", None):
            # The encoding does not tell an empty text from one that is missing.
            result[field] = read
    return result


def read_protobuf(body: bytes) -> dict[str, Any] | None:
    """The object in a request body, or nothing if its kind is not known here.

    Raises :class:`ValueError` for data that is not valid.
    """
    if not body.startswith(MAGIC):
        raise ValueError("not a Kubernetes object")
    envelope = dict(_split(body[len(MAGIC) :]))
    described, raw = envelope.get(1, b""), envelope.get(2, b"")
    if isinstance(described, int) or isinstance(raw, int):
        raise ValueError("unexpected number")
    names = dict(_split(described))
    version, kind = _scalar("s", names.get(1, b"")), _scalar("s", names.get(2, b""))
    if kind not in _MESSAGES:
        return None
    return {"apiVersion": version, "kind": kind, **_message(kind, raw)}
