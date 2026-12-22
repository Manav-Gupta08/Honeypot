"""The metadata services of AWS, Google Cloud and Azure.

Each service answers from a tree of made-up values that describes one instance. The
credentials in it are made for the address that asks for them.
"""

import base64
import hashlib
import json
import re
import secrets
import time
import uuid
from abc import ABC, abstractmethod
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, ClassVar

from honeypot.deception.cloud.common import (
    JSON_TYPE,
    issue_access_key,
    issue_secret,
    new_access_key,
    new_json_web_token,
    random_text,
    utc_time,
)
from honeypot.deception.cloud.metadata.settings import MetadataSettings
from honeypot.deception.iot.common import Enumeration, Finding
from honeypot.deception.web.forms import parse_urlencoded
from honeypot.deception.web.http.profiles import Response
from honeypot.deception.web.http.server import HTTPRequest, normalize_path
from honeypot.sessions.canary import CanaryRegistry

MAX_SESSION_TOKENS = 16
MAX_TOKEN_SECONDS = 21_600
MAX_RESOURCE_CHARACTERS = 256
_TEXT = "text/plain"
_HTML = "text/html"

CREDENTIALS = Finding(
    "metadata-credentials",
    "credential_access",
    "Request for the credentials of the instance",
    "high",
    "",
)
USER_DATA = Finding(
    "metadata-user-data",
    "credential_access",
    "Request for the startup script or custom data, which often hold secrets",
    "medium",
    "",
)
INSTANCE = Enumeration(
    "metadata-instance", "cloud_metadata", "Read the description of the cloud instance"
)


@dataclass
class SourceState:
    """What one source address was given."""

    address: str = ""
    tokens: OrderedDict[str, float] = field(default_factory=OrderedDict)
    """Session tokens of the AWS service and when they expire."""
    credentials: dict[str, tuple[float, dict[str, Any]]] = field(default_factory=dict)
    """Credentials handed out and when they expire."""
    password: str = ""
    """The password in the startup script."""


@dataclass
class Reply:
    response: Response
    findings: list[Finding] = field(default_factory=list)
    enumerations: list[Enumeration] = field(default_factory=list)


class MetadataService(ABC):
    """One provider's metadata service."""

    region: ClassVar[str]
    instance_type: ClassVar[str]

    headers: ClassVar[tuple[tuple[str, str], ...]] = ()
    """Headers of every response."""

    def __init__(self, settings: MetadataSettings, canaries: CanaryRegistry, instance: str) -> None:
        self.settings = settings
        self.region_name = settings.region or self.region
        self.type_name = settings.instance_type or self.instance_type
        self.started = time.time() - settings.uptime_days * 86_400
        self.key_id = secrets.token_hex(20)
        self._canaries = canaries
        self._instance = instance

    @property
    @abstractmethod
    def server(self) -> str:
        """The ``Server`` header."""

    @abstractmethod
    def answer(self, request: HTTPRequest, state: SourceState) -> Reply: ...

    @abstractmethod
    def error(self, status: int) -> Response: ...

    def user_data(self, state: SourceState) -> str:
        if self.settings.user_data is not None:
            return self.settings.user_data
        if not state.password:
            state.password = issue_secret(
                self._canaries,
                random_text(20),
                name="metadata-database-password",
                instance=self._instance,
                source=state.address,
            )
        return (
            "#!/bin/bash\n"
            "set -e\n"
            "apt-get update\n"
            "apt-get install -y nginx postgresql-client\n"
            "cat > /etc/webapp.env <<EOF\n"
            "DB_HOST=db01.internal\n"
            "DB_USER=webapp\n"
            f"DB_PASSWORD={state.password}\n"
            "EOF\n"
            "systemctl restart webapp\n"
        )

    def _cached(self, state: SourceState, name: str) -> dict[str, Any] | None:
        entry = state.credentials.get(name)
        if entry is None or entry[0] <= time.time():
            return None
        return entry[1]


def _json(value: object, *, indent: int | None = None, headers: Any = ()) -> Response:
    return Response(200, JSON_TYPE, tuple(headers), json.dumps(value, indent=indent).encode())


def _parameters(request: HTTPRequest) -> dict[str, str]:
    return dict(parse_urlencoded(request.query.encode()))


# AWS


class AWSService(MetadataService):
    region = "us-east-1"
    instance_type = "t3.medium"

    def __init__(self, settings: MetadataSettings, canaries: CanaryRegistry, instance: str) -> None:
        super().__init__(settings, canaries, instance)
        self.instance_id = f"i-0{secrets.token_hex(8)}"
        self.image_id = f"ami-0{secrets.token_hex(8)}"
        self.signature = base64.encodebytes(secrets.token_bytes(128)).decode().strip()
        self._role = settings.role
        self._tree = self._build()

    @property
    def server(self) -> str:
        return "EC2ws"

    def _build(self) -> dict[str, Any]:
        settings = self.settings
        private, public = str(settings.private_address), str(settings.public_address)
        zone = f"{self.region_name}a"
        internal = f"ip-{private.replace('.', '-')}.ec2.internal"
        suffix = (
            "compute-1.amazonaws.com"
            if self.region_name == "us-east-1"
            else f"{self.region_name}.compute.amazonaws.com"
        )
        external = f"ec2-{public.replace('.', '-')}.{suffix}"
        mac = "0e:" + ":".join(secrets.token_hex(1) for _ in range(5))
        network = private.rsplit(".", 1)[0]
        vpc = f"vpc-0{secrets.token_hex(8)}"
        group = f"sg-0{secrets.token_hex(8)}"
        interface = {
            "device-number": "0",
            "interface-id": f"eni-0{secrets.token_hex(8)}",
            "local-hostname": internal,
            "local-ipv4s": private,
            "mac": mac,
            "owner-id": settings.account_id,
            "public-hostname": external,
            "public-ipv4s": public,
            "security-group-ids": group,
            "security-groups": "web",
            "subnet-id": f"subnet-0{secrets.token_hex(8)}",
            "subnet-ipv4-cidr-block": f"{network}.0/24",
            "vpc-id": vpc,
            "vpc-ipv4-cidr-block": f"{private.rsplit('.', 2)[0]}.0.0/16",
        }
        profile = {
            "Code": "Success",
            "LastUpdated": utc_time(self.started),
            "InstanceProfileArn": (
                f"arn:aws:iam::{settings.account_id}:instance-profile/{self._role}"
            ),
            "InstanceProfileId": f"AIPA{random_text(17, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')}",
        }
        return {
            "ami-id": self.image_id,
            "ami-launch-index": "0",
            "ami-manifest-path": "(unknown)",
            "block-device-mapping": {"ami": "/dev/xvda", "root": "/dev/xvda"},
            "hostname": internal,
            "iam": {
                "info": json.dumps(profile, indent=2),
                "security-credentials": {self._role: ""},
            },
            "instance-action": "none",
            "instance-id": self.instance_id,
            "instance-life-cycle": "on-demand",
            "instance-type": self.type_name,
            "local-hostname": internal,
            "local-ipv4": private,
            "mac": mac,
            "network": {"interfaces": {"macs": {mac: interface}}},
            "placement": {
                "availability-zone": zone,
                "region": self.region_name,
            },
            "profile": "default-hvm",
            "public-hostname": external,
            "public-ipv4": public,
            "reservation-id": f"r-0{secrets.token_hex(8)}",
            "security-groups": "web",
            "services": {"domain": "amazonaws.com", "partition": "aws"},
        }

    def error(self, status: int) -> Response:
        title = {
            400: "Bad Request",
            401: "Unauthorized",
            403: "Forbidden",
            404: "Not Found",
            405: "Method Not Allowed",
        }.get(status, "Error")
        body = (
            '<?xml version="1.0" encoding="iso-8859-1"?>\n'
            '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN"\n'
            '\t"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">\n'
            '<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en" lang="en">\n <head>\n'
            f"  <title>{status} - {title}</title>\n </head>\n <body>\n"
            f"  <h1>{status} - {title}</h1>\n </body>\n</html>\n"
        )
        return Response(status, _HTML, (), body.encode())

    def answer(self, request: HTTPRequest, state: SourceState) -> Reply:
        path = (normalize_path(request.path) or "/").rstrip("/")
        if request.method == "PUT":
            return Reply(
                self._new_token(request, state) if path == "/latest/api/token" else self.error(405)
            )
        if request.method not in ("GET", "HEAD"):
            return Reply(self.error(405))
        reply = Reply(self.error(404))
        parts = path.split("/")[1:] if path else []
        if parts[:2] == ["latest", "user-data"] and len(parts) == 2:
            reply.findings.append(USER_DATA)
        elif parts[1:4] == ["meta-data", "iam", "security-credentials"] and len(parts) == 5:
            reply.findings.append(CREDENTIALS)
        elif len(parts) > 1:
            reply.enumerations.append(INSTANCE)
        token = request.header("x-aws-ec2-metadata-token")
        if token is None:
            if self.settings.require_token and parts:
                reply.response = self.error(401)
                return reply
        elif state.tokens.get(token, 0.0) <= time.time():
            reply.response = self.error(401)
            return reply
        text = self._read(parts, state)
        if text is not None:
            remaining = int(state.tokens[token] - time.time()) if token is not None else None
            headers = (
                ()
                if remaining is None
                else (("X-Aws-Ec2-Metadata-Token-Ttl-Seconds", str(remaining)),)
            )
            reply.response = Response(200, _TEXT, headers, text.encode())
        return reply

    def _new_token(self, request: HTTPRequest, state: SourceState) -> Response:
        # The service refuses requests that went through a proxy.
        if request.header("x-forwarded-for") is not None:
            return self.error(403)
        lifetime = request.header("x-aws-ec2-metadata-token-ttl-seconds") or ""
        if not re.fullmatch(r"[0-9]{1,5}", lifetime) or not 1 <= int(lifetime) <= MAX_TOKEN_SECONDS:
            return self.error(400)
        token = "AQAEA" + base64.urlsafe_b64encode(secrets.token_bytes(38)).decode()[:51]
        state.tokens[token] = time.time() + int(lifetime)
        while len(state.tokens) > MAX_SESSION_TOKENS:
            state.tokens.popitem(last=False)
        headers = (("X-Aws-Ec2-Metadata-Token-Ttl-Seconds", lifetime),)
        return Response(200, _TEXT, headers, token.encode())

    def _read(self, parts: list[str], state: SourceState) -> str | None:
        if not parts:
            return "1.0\nlatest"
        if parts[0] not in ("latest", "1.0"):
            return None
        match parts[1:]:
            case []:
                return "dynamic\nmeta-data\nuser-data"
            case ["user-data"]:
                return self.user_data(state)
            case ["dynamic"]:
                return "instance-identity/"
            case ["dynamic", "instance-identity"]:
                return "document\npkcs7\nsignature"
            case ["dynamic", "instance-identity", "document"]:
                return self._identity()
            case ["dynamic", "instance-identity", "pkcs7" | "signature"]:
                return self.signature
            case ["meta-data", "iam", "security-credentials", self._role]:
                return json.dumps(self._credentials(state), indent=2)
            case ["meta-data", *rest]:
                node: Any = self._tree
                for part in rest:
                    if not isinstance(node, dict) or part not in node:
                        return None
                    node = node[part]
                if isinstance(node, dict):
                    return "\n".join(
                        f"{name}/" if isinstance(value, dict) else name
                        for name, value in node.items()
                    )
                return str(node)
        return None

    def _identity(self) -> str:
        document = {
            "accountId": self.settings.account_id,
            "architecture": "x86_64",
            "availabilityZone": f"{self.region_name}a",
            "billingProducts": None,
            "devpayProductCodes": None,
            "marketplaceProductCodes": None,
            "imageId": self.image_id,
            "instanceId": self.instance_id,
            "instanceType": self.type_name,
            "kernelId": None,
            "pendingTime": utc_time(self.started),
            "privateIp": str(self.settings.private_address),
            "ramdiskId": None,
            "region": self.region_name,
            "version": "2017-09-30",
        }
        return json.dumps(document, indent=2)

    def _credentials(self, state: SourceState) -> dict[str, Any]:
        known = self._cached(state, self._role)
        if known is not None:
            return known
        now = time.time()
        lifetime = self.settings.credential_lifetime_seconds
        key = new_access_key(self.settings.account_id, temporary=True)
        issue_access_key(
            self._canaries,
            key,
            name="metadata-aws-key",
            instance=self._instance,
            source=state.address,
        )
        value = {
            "Code": "Success",
            "LastUpdated": utc_time(now),
            "Type": "AWS-HMAC",
            "AccessKeyId": key.key_id,
            "SecretAccessKey": key.secret,
            "Token": key.token,
            "Expiration": utc_time(now + lifetime),
        }
        # New credentials appear some minutes before the old ones expire.
        state.credentials[self._role] = (now + lifetime - 300, value)
        return value


# Google Cloud


def _camel_case(name: str) -> str:
    head, *rest = name.split("-")
    return head + "".join(part.capitalize() for part in rest)


def _as_json(value: Any) -> Any:
    if isinstance(value, dict):
        return {_camel_case(key): _as_json(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_as_json(item) for item in value]
    return value


class GCPService(MetadataService):
    region = "us-central1"
    instance_type = "e2-medium"
    # Client libraries recognise the service by this header.
    headers = (("Metadata-Flavor", "Google"),)

    def __init__(self, settings: MetadataSettings, canaries: CanaryRegistry, instance: str) -> None:
        super().__init__(settings, canaries, instance)
        self.numeric_id = secrets.randbelow(9 * 10**18) + 10**18
        self.email = f"{settings.role}@{settings.project_id}.iam.gserviceaccount.com"

    @property
    def server(self) -> str:
        return "Metadata Server for VM"

    def error(self, status: int) -> Response:
        title = {403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed"}.get(
            status, "Bad Request"
        )
        reason = {
            403: "Your client does not have permission to get URL from this server. "
            "Missing Metadata-Flavor:Google header.",
            404: "The requested URL was not found on this server.",
        }.get(status, "Your client has issued a malformed or illegal request.")
        body = (
            "<!DOCTYPE html>\n<html lang=en>\n  <meta charset=utf-8>\n"
            f"  <title>Error {status} ({title})!!1</title>\n"
            f"  <p><b>{status}.</b> <ins>That\u2019s an error.</ins>\n  <p>{reason}\n"
        )
        return Response(status, "text/html; charset=UTF-8", (), body.encode())

    def _tree(self, state: SourceState) -> dict[str, Any]:
        settings = self.settings
        project = settings.account_id
        zone = f"projects/{project}/zones/{self.region_name}-a"
        account = {
            "aliases": ["default"],
            "email": self.email,
            "scopes": ["https://www.googleapis.com/auth/cloud-platform"],
        }
        private = str(settings.private_address)
        interface = {
            "access-configs": [
                {"external-ip": str(settings.public_address), "type": "ONE_TO_ONE_NAT"}
            ],
            "ip": private,
            "mac": "42:01:" + ":".join(f"{int(part):02x}" for part in private.split(".")),
            "mtu": 1460,
            "network": f"projects/{project}/networks/default",
        }
        host = f"{settings.instance_name}.c.{settings.project_id}.internal"
        return {
            "instance": {
                "attributes": {"startup-script": self.user_data(state)},
                "description": "",
                "hostname": host,
                "id": self.numeric_id,
                "image": "projects/debian-cloud/global/images/family/debian-12",
                "machine-type": f"projects/{project}/machineTypes/{self.type_name}",
                "name": settings.instance_name,
                "network-interfaces": [interface],
                "service-accounts": {self.email: account, "default": account},
                "tags": ["http-server", "https-server"],
                "zone": zone,
            },
            "project": {
                "attributes": {"enable-oslogin": "FALSE"},
                "numeric-project-id": int(project),
                "project-id": settings.project_id,
            },
        }

    def answer(self, request: HTTPRequest, state: SourceState) -> Reply:
        if request.method not in ("GET", "HEAD"):
            return Reply(self.error(405))
        path = normalize_path(request.path) or "/"
        parts = [part for part in path.split("/") if part]
        secret = len(parts) > 2 and parts[-1] in ("token", "identity")
        parameters = _parameters(request)
        recursive = parameters.get("recursive", "").lower() == "true"
        reply = Reply(self.error(404))
        if secret:
            reply.findings.append(CREDENTIALS)
        elif "startup-script" in parts or (recursive and parts[2:] in ([], ["instance"])):
            reply.findings.append(USER_DATA)
        elif len(parts) > 1:
            reply.enumerations.append(INSTANCE)
        if parts and (request.header("metadata-flavor") or "").lower() != "google":
            reply.response = self.error(403)
            return reply
        if not parts:
            reply.response = Response(200, "application/text", (), b"computeMetadata/\n")
            return reply
        if parts[0] != "computeMetadata" or parts[1:2] not in ([], ["v1"]):
            return reply
        if len(parts) == 1:
            reply.response = Response(200, "application/text", (), b"v1/\n")
            return reply
        if secret:
            response = self._secret(parts[2:], parameters, state)
            if response is not None:
                reply.response = response
            return reply
        node: Any = self._tree(state)
        for part in parts[2:]:
            if (
                isinstance(node, list)
                and part.isdigit()
                and len(part) < 4
                and int(part) < len(node)
            ):
                node = node[int(part)]
            elif isinstance(node, dict) and part in node:
                node = node[part]
            else:
                return reply
        reply.response = self._render(node, recursive, parameters.get("alt", ""))
        return reply

    @staticmethod
    def _render(node: Any, recursive: bool, alt: str) -> Response:
        nested = isinstance(node, dict) or (
            isinstance(node, list) and bool(node) and isinstance(node[0], dict)
        )
        if (nested and recursive) or alt == "json":
            return _json(_as_json(node))
        if isinstance(node, dict):
            names = [
                f"{key}/"
                if isinstance(value, dict)
                or (isinstance(value, list) and isinstance(value[0], dict))
                else key
                for key, value in node.items()
            ]
            names.extend(["identity", "token"] if "scopes" in node else [])
            text = "".join(f"{name}\n" for name in names)
        elif nested:
            text = "".join(f"{index}/\n" for index in range(len(node)))
        elif isinstance(node, list):
            text = "".join(f"{item}\n" for item in node)
        else:
            text = str(node)
        return Response(200, "application/text", (), text.encode())

    def _secret(
        self, parts: list[str], parameters: dict[str, str], state: SourceState
    ) -> Response | None:
        match parts:
            case ["instance", "service-accounts", account, "token" | "identity" as kind]:
                if account not in ("default", self.email):
                    return None
            case _:
                return None
        now = int(time.time())
        if kind == "identity":
            audience = parameters.get("audience", "")[:MAX_RESOURCE_CHARACTERS]
            if not audience:
                return Response(400, _TEXT, (), b"non-empty audience parameter required")
            claims = {
                "aud": audience,
                "azp": str(self.numeric_id),
                "email": self.email,
                "email_verified": True,
                "exp": now + 3600,
                "iat": now,
                "iss": "https://accounts.google.com",
                "sub": str(self.numeric_id),
            }
            token = new_json_web_token(claims, key_id=self.key_id)
            self._issue(token, "metadata-gcp-identity", state)
            return Response(200, _TEXT, (), token.encode())
        known = self._cached(state, "token")
        if known is None:
            token = "ya29.c." + random_text(200)
            self._issue(token, "metadata-gcp-token", state)
            known = {"access_token": token, "expires": now + 3599}
            state.credentials["token"] = (now + 3300, known)
        return _json(
            {
                "access_token": known["access_token"],
                "expires_in": known["expires"] - now,
                "token_type": "Bearer",
            }
        )

    def _issue(self, token: str, name: str, state: SourceState) -> None:
        issue_secret(
            self._canaries, token, name=name, instance=self._instance, source=state.address
        )


# Azure


class AzureService(MetadataService):
    region = "eastus"
    instance_type = "Standard_B2s"

    def __init__(self, settings: MetadataSettings, canaries: CanaryRegistry, instance: str) -> None:
        super().__init__(settings, canaries, instance)
        self.machine_id = str(uuid.uuid4())
        self.subscription = str(uuid.uuid4())
        self.tenant = str(uuid.uuid4())
        self.client = str(uuid.uuid4())
        self.mac = "000D3A" + secrets.token_hex(3).upper()

    @property
    def server(self) -> str:
        return "IMDS/150.870.65.1854"

    def error(self, status: int) -> Response:
        message = {
            400: "Bad request. Required metadata header not specified",
            404: "Not found",
            405: "Method not allowed",
        }.get(status, "Bad request")
        return Response(status, JSON_TYPE, (), json.dumps({"error": message}).encode())

    def answer(self, request: HTTPRequest, state: SourceState) -> Reply:
        path = (normalize_path(request.path) or "/").rstrip("/").lower()
        parameters = _parameters(request)
        reply = Reply(self.error(404))
        if path == "/metadata/identity/oauth2/token":
            reply.findings.append(CREDENTIALS)
        elif path.endswith(("/customdata", "/userdata")):
            reply.findings.append(USER_DATA)
        elif path.startswith("/metadata"):
            reply.enumerations.append(INSTANCE)
        if not path.startswith("/metadata"):
            return reply
        if request.method not in ("GET", "HEAD"):
            reply.response = self.error(405)
            return reply
        if (request.header("metadata") or "").lower() != "true":
            reply.response = self.error(400)
            return reply
        if request.header("x-forwarded-for") is not None:
            reply.response = self.error(400)
            return reply
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", parameters.get("api-version", "")):
            message = {"error": "Bad request. api-version was not specified in the request"}
            reply.response = Response(400, JSON_TYPE, (), json.dumps(message).encode())
            return reply
        if path == "/metadata/identity/oauth2/token":
            reply.response = self._token(parameters, state)
            return reply
        parts = path.split("/")[2:]
        if parts[:1] != ["instance"]:
            return reply
        node: Any = self._tree(state)
        for part in parts[1:]:
            if isinstance(node, dict):
                node = {key.lower(): value for key, value in node.items()}.get(part)
            elif isinstance(node, list) and part.isdigit() and len(part) < 4:
                node = node[int(part)] if int(part) < len(node) else None
            else:
                node = None
            if node is None:
                return reply
        if parameters.get("format", "").lower() == "text" and not isinstance(node, dict | list):
            reply.response = Response(200, _TEXT, (), str(node).encode())
        else:
            reply.response = _json(node)
        return reply

    def _tree(self, state: SourceState) -> dict[str, Any]:
        settings = self.settings
        group = settings.project_id
        user_data = base64.b64encode(self.user_data(state).encode()).decode()
        network = str(settings.private_address).rsplit(".", 1)[0]
        address = {
            "privateIpAddress": str(settings.private_address),
            "publicIpAddress": str(settings.public_address),
        }
        return {
            "compute": {
                "azEnvironment": "AzurePublicCloud",
                "customData": "",
                "location": self.region_name,
                "name": settings.instance_name,
                "offer": "0001-com-ubuntu-server-focal",
                "osType": "Linux",
                "provider": "Microsoft.Compute",
                "publisher": "canonical",
                "resourceGroupName": group,
                "resourceId": (
                    f"/subscriptions/{self.subscription}/resourceGroups/{group}/providers/"
                    f"Microsoft.Compute/virtualMachines/{settings.instance_name}"
                ),
                "sku": "20_04-lts-gen2",
                "subscriptionId": self.subscription,
                "tags": "environment:production;service:web",
                "userData": user_data,
                "vmId": self.machine_id,
                "vmSize": self.type_name,
                "zone": "1",
            },
            "network": {
                "interface": [
                    {
                        "ipv4": {
                            "ipAddress": [address],
                            "subnet": [{"address": f"{network}.0", "prefix": "24"}],
                        },
                        "ipv6": {"ipAddress": []},
                        "macAddress": self.mac,
                    }
                ]
            },
        }

    def _token(self, parameters: dict[str, str], state: SourceState) -> Response:
        resource = parameters.get("resource", "")[:MAX_RESOURCE_CHARACTERS]
        if not resource:
            body = {
                "error": "invalid_request",
                "error_description": "Required query variable 'resource' is missing",
            }
            return Response(400, JSON_TYPE, (), json.dumps(body).encode())
        now = int(time.time())
        name = f"token:{hashlib.sha256(resource.encode()).hexdigest()[:16]}"
        known = self._cached(state, name)
        if known is None:
            expires = now + 86_399
            claims = {
                "aud": resource,
                "iss": f"https://sts.windows.net/{self.tenant}/",
                "iat": now,
                "nbf": now,
                "exp": expires,
                "appid": self.client,
                "oid": self.machine_id,
                "sub": self.machine_id,
                "tid": self.tenant,
                "ver": "1.0",
            }
            token = new_json_web_token(claims, key_id=self.key_id)
            issue_secret(
                self._canaries,
                token,
                name="metadata-azure-token",
                instance=self._instance,
                source=state.address,
            )
            known = {"access_token": token, "issued": now, "expires": expires}
            if len(state.credentials) >= MAX_SESSION_TOKENS:
                state.credentials.clear()
            state.credentials[name] = (expires - 300, known)
        return _json(
            {
                "access_token": known["access_token"],
                "client_id": self.client,
                "expires_in": str(known["expires"] - now),
                "expires_on": str(known["expires"]),
                "ext_expires_in": "86399",
                "not_before": str(known["issued"]),
                "resource": resource,
                "token_type": "Bearer",
            }
        )


SERVICES: dict[str, type[MetadataService]] = {
    "aws": AWSService,
    "gcp": GCPService,
    "azure": AzureService,
}
