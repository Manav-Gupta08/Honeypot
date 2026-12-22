"""Reading, changing and selecting the objects that clients send and ask for."""

import json
import re
from typing import Any, Final

import yaml

from honeypot.deception.cloud.common import load_json
from honeypot.deception.cloud.kubernetes.cluster import KubernetesError
from honeypot.deception.cloud.kubernetes.protobuf import MAGIC, read_protobuf
from honeypot.deception.cloud.kubernetes.resources import Object, dictionary, text

MAX_YAML_BYTES = 65_536
MAX_DEPTH = 50
MAX_VALUES = 20_000
MAX_SELECTOR = 1024
MAX_PATCH_STEPS = 200
_SET = re.compile(r"^([^\s!=,()]{1,300})\s{1,4}(in|notin)\s{0,4}\(([^()]{0,512})\)$")
_COMPARE = re.compile(r"^([^\s!=,()]{1,300})\s{0,4}(==|=|!=)\s{0,4}([^\s!=,()]{0,300})$")
_REQUIREMENT = re.compile(r"[^,()]{1,512}(?:\([^()]{0,512}\))?")


class _Loader(yaml.SafeLoader):
    """Reads YAML without aliases, which can blow a small text up, and without dates."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.events.AliasEvent):
            raise yaml.YAMLError("aliases are not supported")
        return super().compose_node(parent, index)


_Loader.yaml_implicit_resolvers = {
    first: [(tag, pattern) for tag, pattern in resolvers if tag != "tag:yaml.org,2002:timestamp"]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def is_small(value: object) -> bool:
    """Whether a value is neither nested too deeply nor made of too many parts."""
    level, count = [value], 0
    for _ in range(MAX_DEPTH):
        inner: list[object] = []
        for item in level:
            if isinstance(item, dict):
                inner.extend(item.values())
            elif isinstance(item, list):
                inner.extend(item)
        count += len(inner)
        if not inner:
            return True
        if count > MAX_VALUES:
            return False
        level = inner
    return False


def read_document(body: bytes, content_type: str) -> object:
    """The value in a request body, which is JSON, YAML or protocol buffers."""
    value: object
    try:
        if "protobuf" in content_type or body.startswith(MAGIC):
            value = read_protobuf(body)
            if value is None:
                raise KubernetesError(
                    415,
                    "UnsupportedMediaType",
                    "the body of the request was in an unknown format - accepted media types "
                    "include: application/json, application/yaml",
                )
        elif "yaml" in content_type and not body.lstrip().startswith((b"{", b"[")):
            if len(body) > MAX_YAML_BYTES:
                raise ValueError("document too large")
            loaded = yaml.load(body, Loader=_Loader)  # noqa: S506 - derived from SafeLoader
            # Values that JSON does not have are refused here.
            value = load_json(json.dumps(loaded).encode())
        else:
            value = load_json(body)
    except (ValueError, TypeError, RecursionError, yaml.YAMLError):
        raise KubernetesError(
            400, "BadRequest", "the object provided is unrecognized (must be of type Object)"
        ) from None
    if not is_small(value):
        raise KubernetesError(413, "RequestEntityTooLarge", "limit is 3145728")
    return value


# Patches


def merge(old: object, change: object) -> object:
    """Apply a JSON merge patch (RFC 7386)."""
    if not isinstance(change, dict):
        return change
    result = dict(dictionary(old))
    for key, value in change.items():
        if value is None:
            result.pop(key, None)
        else:
            result[key] = merge(result.get(key), value)
    return result


def _merge_key(items: list[Any]) -> str | None:
    """The field that tells the entries of a list apart, as Kubernetes defines it."""
    for key in ("name", "mountPath", "containerPort", "port", "uid"):
        if items and all(isinstance(item, dict) and key in item for item in items):
            return key
    return None


def strategic_merge(old: object, change: object) -> object:
    """Apply a strategic merge patch: like a merge patch, but lists of named entries merge."""
    if isinstance(change, list):
        plain = [item for item in change if not (isinstance(item, dict) and "$patch" in item)]
        deleted = [item for item in change if isinstance(item, dict) and "$patch" in item]
        before = old if isinstance(old, list) else []
        key = _merge_key([*before, *change])
        if key is None:
            return plain
        entries = {json.dumps(item[key]): item for item in before}
        for item in deleted:
            entries.pop(json.dumps(item[key]), None)
        for item in plain:
            name = json.dumps(item[key])
            entries[name] = strategic_merge(entries.get(name), item)
        return list(entries.values())
    if not isinstance(change, dict):
        return change
    result = {} if change.get("$patch") == "replace" else dict(dictionary(old))
    for name, value in change.items():
        if name.startswith(("$patch", "$setElementOrder/", "$retainKeys", "$deleteFromPrimitive")):
            continue
        if value is None:
            result.pop(name, None)
        else:
            result[name] = strategic_merge(result.get(name), value)
    return result


def json_patch(old: object, steps: object) -> object:
    """Apply a JSON patch (RFC 6902)."""
    invalid = KubernetesError(422, "Invalid", "the server rejected our request due to an error")
    if not isinstance(steps, list) or len(steps) > MAX_PATCH_STEPS:
        raise invalid
    root: Any = {"": json.loads(json.dumps(old))}
    for step in steps:
        step = dictionary(step)
        operation, path = text(step.get("op")), text(step.get("path"))
        if operation not in ("add", "remove", "replace", "test") or len(path) > 4096:
            raise invalid
        parts = [part.replace("~1", "/").replace("~0", "~") for part in ("" + path).split("/")[1:]]
        target, keys = root, ["", *parts]
        try:
            for key in keys[:-1]:
                target = target[int(key)] if isinstance(target, list) else target[key]
            last, value = keys[-1], step.get("value")
            if isinstance(target, list):
                if operation == "add":
                    target.insert(len(target) if last == "-" else int(last), value)
                elif operation == "remove":
                    del target[int(last)]
                elif operation == "replace":
                    target[int(last)] = value
                elif target[int(last)] != value:
                    raise invalid
            elif not isinstance(target, dict):
                raise invalid
            elif operation == "add":
                target[last] = value
            elif operation == "remove":
                del target[last]
            elif operation == "replace":
                target[last]
                target[last] = value
            elif target[last] != value:
                raise invalid
        except (KeyError, IndexError, ValueError, TypeError):
            raise invalid from None
    return root.get("")


# Selectors


def _field(item: Object, path: str) -> str:
    value: object = item
    for part in path.split(".")[:16]:
        value = dictionary(value).get(part)
    return value if isinstance(value, str) else ""


def matches(item: Object, labels: str, fields: str) -> bool:
    """Whether an object is among those that the selectors of a request ask for."""
    has = dictionary(dictionary(item.get("metadata")).get("labels"))
    for requirement in _REQUIREMENT.findall(labels[:MAX_SELECTOR]):
        requirement = requirement.strip()
        if found := _SET.match(requirement):
            values = {value.strip() for value in found[3].split(",")}
            if (has.get(found[1]) in values) != (found[2] == "in"):
                return False
        elif found := _COMPARE.match(requirement):
            if (has.get(found[1]) == found[3]) != (found[2] != "!="):
                return False
        elif requirement.startswith("!"):
            if requirement[1:].strip() in has:
                return False
        elif requirement and requirement not in has:
            return False
    for requirement in fields[:MAX_SELECTOR].split(","):
        found = _COMPARE.match(requirement.strip())
        if found and (_field(item, found[1]) == found[3]) != (found[2] != "!="):
            return False
    return True


# The description of the interface


def openapi_paths(kinds: list[tuple[str, str, str]]) -> dict[str, Any]:
    """The part of the OpenAPI document that tells kubectl that the server checks fields.

    ``kinds`` are the path of a single object, its group and version, and its kind.
    """
    paths: Final[dict[str, Any]] = {}
    for path, group_version, kind in kinds:
        group, _, version = group_version.rpartition("/")
        names = ("dryRun", "fieldManager", "fieldValidation")
        paths[path] = {
            "patch": {
                "description": f"partially update the specified {kind}",
                "parameters": [
                    {"name": name, "in": "query", "schema": {"type": "string"}} for name in names
                ],
                "responses": {"200": {"description": "OK"}},
                "x-kubernetes-action": "patch",
                "x-kubernetes-group-version-kind": {
                    "group": group,
                    "kind": kind,
                    "version": version,
                },
            }
        }
    return paths
