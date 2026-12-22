"""The S3 REST API, and the few calls of AWS STS that check an access key."""

import base64
import binascii
import json
import re
import secrets
import time
from dataclasses import dataclass, field
from email.utils import formatdate
from html import unescape
from typing import Final
from urllib.parse import quote, unquote
from xml.sax.saxutils import escape

from honeypot.common.text import decode_bytes
from honeypot.deception.cloud.s3.settings import BUCKET_NAME, MAX_KEY_LENGTH
from honeypot.deception.cloud.s3.store import Bucket, Store, StoredObject
from honeypot.deception.database.common import detect_ransom_note
from honeypot.deception.iot.common import EVIDENCE_LIMIT, Enumeration, Finding
from honeypot.deception.web.forms import parse_urlencoded
from honeypot.deception.web.http.profiles import Response
from honeypot.deception.web.http.server import HTTPRequest

XML_TYPE = "application/xml"
NAMESPACE = 'xmlns="http://s3.amazonaws.com/doc/2006-03-01/"'
MAX_KEYS = 1000
MAX_DELETE_KEYS = 1000
_DECLARATION = '<?xml version="1.0" encoding="UTF-8"?>\n'
_KEY_ELEMENT = re.compile(r"<Key>([^<]{1,4096})</Key>")
_SUBRESOURCES: Final = frozenset(
    {
        "accelerate",
        "acl",
        "cors",
        "encryption",
        "lifecycle",
        "location",
        "logging",
        "notification",
        "object-lock",
        "ownershipControls",
        "policy",
        "policyStatus",
        "publicAccessBlock",
        "replication",
        "requestPayment",
        "tagging",
        "versioning",
        "website",
    }
)
# What reading a subresource that nobody set returns: an error code, or an element.
_MISSING: Final = {
    "cors": ("NoSuchCORSConfiguration", "The CORS configuration does not exist"),
    "encryption": (
        "ServerSideEncryptionConfigurationNotFoundError",
        "The server side encryption configuration was not found",
    ),
    "lifecycle": ("NoSuchLifecycleConfiguration", "The lifecycle configuration does not exist"),
    "object-lock": (
        "ObjectLockConfigurationNotFoundError",
        "Object Lock configuration does not exist for this bucket",
    ),
    "ownershipControls": (
        "OwnershipControlsNotFoundError",
        "The bucket ownership controls were not found",
    ),
    "policy": ("NoSuchBucketPolicy", "The bucket policy does not exist"),
    "policyStatus": ("NoSuchBucketPolicy", "The bucket policy does not exist"),
    "publicAccessBlock": (
        "NoSuchPublicAccessBlockConfiguration",
        "The public access block configuration was not found",
    ),
    "replication": (
        "ReplicationConfigurationNotFoundError",
        "The replication configuration was not found",
    ),
    "tagging": ("NoSuchTagSet", "The TagSet does not exist"),
    "website": (
        "NoSuchWebsiteConfiguration",
        "The specified bucket does not have a website configuration",
    ),
}
_EMPTY: Final = {
    "accelerate": "AccelerateConfiguration",
    "logging": "BucketLoggingStatus",
    "notification": "NotificationConfiguration",
    "versioning": "VersioningConfiguration",
}
_ACCESS_SETTINGS: Final = frozenset({"acl", "policy", "publicAccessBlock", "ownershipControls"})
_COPIED_HEADERS: Final = ("cache-control", "content-disposition", "content-language")


@dataclass
class Identity:
    """Who sent a request."""

    key_id: str | None = None

    @property
    def anonymous(self) -> bool:
        return self.key_id is None


@dataclass
class Outcome:
    response: Response
    findings: list[Finding] = field(default_factory=list)
    enumerations: list[Enumeration] = field(default_factory=list)
    uploaded: tuple[str, str | None, bytes] | None = None
    """Name, content type and content of an object the request stored."""
    downloaded: tuple[str, bytes] | None = None


class S3Error(Exception):
    def __init__(self, status: int, code: str, message: str, **details: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.details = details

    def response(self) -> Response:
        details = "".join(
            f"<{name}>{escape(value)}</{name}>" for name, value in self.details.items()
        )
        body = (
            f"{_DECLARATION}<Error><Code>{self.code}</Code>"
            f"<Message>{escape(self.message)}</Message>{details}"
            f"<RequestId>{secrets.token_hex(8).upper()}</RequestId>"
            f"<HostId>{base64.b64encode(secrets.token_bytes(56)).decode()}</HostId></Error>"
        )
        return Response(self.status, XML_TYPE, (), body.encode())


def access_denied() -> S3Error:
    return S3Error(403, "AccessDenied", "Access Denied")


def _xml(body: str, *headers: tuple[str, str]) -> Response:
    return Response(200, XML_TYPE, headers, (_DECLARATION + body).encode())


def _iso(timestamp: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(timestamp))


def _header_text(value: str) -> str:
    """A value that a client sent, fit for a response header."""
    return value.encode("ascii", "replace").decode()[:1024]


def _parameters(query: str) -> dict[str, str]:
    return dict(parse_urlencoded(query.encode()))


class S3API:
    """Answers requests from the copy of the buckets that belongs to a source."""

    def __init__(self, region: str, account: str) -> None:
        self.region = region
        self.account = account
        self.owner = secrets.token_hex(32)

    def handle(
        self, request: HTTPRequest, body: bytes, bucket: str, key: str, store: Store, who: Identity
    ) -> Outcome:
        """Answer a request about ``bucket`` and ``key``, either of which may be empty."""
        outcome = Outcome(Response(200, XML_TYPE, (), b""))
        try:
            if not bucket:
                outcome.response = self._service(request, body, store, who, outcome)
            elif not key:
                outcome.response = self._bucket(request, body, bucket, store, who, outcome)
            else:
                outcome.response = self._object(request, body, bucket, key, store, who, outcome)
        except S3Error as error:
            outcome.response = error.response()
        return outcome

    # The account

    def _service(
        self, request: HTTPRequest, body: bytes, store: Store, who: Identity, outcome: Outcome
    ) -> Response:
        if request.method == "POST":
            return self._security_token_service(body, who, outcome)
        if request.method not in ("GET", "HEAD"):
            raise _not_allowed()
        outcome.enumerations.append(
            Enumeration("s3-list-buckets", "cloud_enumeration", "Listed the buckets of the account")
        )
        if who.anonymous:
            raise access_denied()
        buckets = "".join(
            f"<Bucket><Name>{name}</Name><CreationDate>{_iso(bucket.created)}</CreationDate>"
            "</Bucket>"
            for name, bucket in sorted(store.buckets.items())
        )
        return _xml(
            f"<ListAllMyBucketsResult {NAMESPACE}><Owner><ID>{self.owner}</ID></Owner>"
            f"<Buckets>{buckets}</Buckets></ListAllMyBucketsResult>"
        )

    def _security_token_service(self, body: bytes, who: Identity, outcome: Outcome) -> Response:
        """AWS answers these at other hosts, but clients with a set endpoint send them here."""
        action = dict(parse_urlencoded(body)).get("Action", "")
        if not action:
            raise _not_allowed()
        outcome.enumerations.append(
            Enumeration("s3-identity", "cloud_enumeration", "Asked whose access key it holds")
        )
        namespace = 'xmlns="https://sts.amazonaws.com/doc/2011-06-15/"'
        metadata = f"<ResponseMetadata><RequestId>{secrets.token_hex(16)}</RequestId>"
        metadata += "</ResponseMetadata>"
        user = f"arn:aws:iam::{self.account}:user/webapp"
        if action != "GetCallerIdentity" or who.anonymous:
            message = (
                f"User: {user} is not authorized to perform: {action[:128]}"
                if not who.anonymous
                else "Request is missing Authentication Token"
            )
            code = "MissingAuthenticationToken" if who.anonymous else "AccessDenied"
            text = (
                f"<ErrorResponse {namespace}><Error><Type>Sender</Type><Code>{code}</Code>"
                f"<Message>{escape(message)}</Message></Error></ErrorResponse>"
            )
            return Response(403, "text/xml", (), text.encode())
        text = (
            f"<GetCallerIdentityResponse {namespace}><GetCallerIdentityResult>"
            f"<Arn>{user}</Arn><UserId>AIDA{self.owner[:17].upper()}</UserId>"
            f"<Account>{self.account}</Account></GetCallerIdentityResult>{metadata}"
            "</GetCallerIdentityResponse>"
        )
        return Response(200, "text/xml", (), text.encode())

    # Buckets

    def _find(self, name: str, store: Store, outcome: Outcome) -> Bucket:
        bucket = store.buckets.get(name)
        if bucket is None:
            outcome.enumerations.append(
                Enumeration("s3-bucket-probe", "cloud_enumeration", "Tried a bucket name")
            )
            raise S3Error(
                404, "NoSuchBucket", "The specified bucket does not exist", BucketName=name
            )
        return bucket

    def _bucket(
        self,
        request: HTTPRequest,
        body: bytes,
        name: str,
        store: Store,
        who: Identity,
        outcome: Outcome,
    ) -> Response:
        parameters = _parameters(request.query)
        subresource = next((item for item in parameters if item in _SUBRESOURCES), None)
        method = request.method
        if method == "PUT" and subresource is None:
            return self._create(name, store, who)
        bucket = self._find(name, store, outcome)
        reads = method in ("GET", "HEAD")
        if who.anonymous and not (bucket.public and reads and subresource in (None, "location")):
            raise access_denied()
        if subresource is not None:
            return self._subresource(method, subresource, body, name, bucket, store, outcome)
        if method == "HEAD":
            return Response(200, XML_TYPE, (), b"")
        if method == "GET":
            outcome.enumerations.append(
                Enumeration("s3-list-objects", "cloud_enumeration", "Listed a bucket")
            )
            if "uploads" in parameters:
                return _xml(
                    f"<ListMultipartUploadsResult {NAMESPACE}><Bucket>{name}</Bucket>"
                    "<IsTruncated>false</IsTruncated></ListMultipartUploadsResult>"
                )
            if "versions" in parameters:
                return self._list_versions(name, bucket)
            return self._list(name, bucket, parameters)
        if method == "POST" and "delete" in parameters:
            return self._delete_objects(name, body, bucket, store, outcome)
        if method == "DELETE":
            outcome.findings.append(
                Finding(
                    "s3-bucket-delete",
                    "data_destruction",
                    "Deleted a bucket",
                    "high",
                    name,
                )
            )
            if bucket.objects:
                raise S3Error(
                    409,
                    "BucketNotEmpty",
                    "The bucket you tried to delete is not empty",
                    BucketName=name,
                )
            del store.buckets[name]
            return Response(204, XML_TYPE, (), b"")
        raise _not_allowed()

    def _create(self, name: str, store: Store, who: Identity) -> Response:
        if who.anonymous:
            raise access_denied()
        if not BUCKET_NAME.match(name):
            raise S3Error(400, "InvalidBucketName", "The specified bucket is not valid.")
        if name in store.buckets:
            raise S3Error(
                409,
                "BucketAlreadyOwnedByYou",
                "Your previous request to create the named bucket succeeded and you already "
                "own it.",
                BucketName=name,
            )
        if not store.create(name):
            raise S3Error(
                400, "TooManyBuckets", "You have attempted to create more buckets than allowed"
            )
        return Response(200, XML_TYPE, (("Location", f"/{name}"),), b"")

    def _subresource(
        self,
        method: str,
        subresource: str,
        body: bytes,
        name: str,
        bucket: Bucket,
        store: Store,
        outcome: Outcome,
    ) -> Response:
        if method in ("GET", "HEAD"):
            if subresource == "location":
                region = "" if self.region == "us-east-1" else self.region
                return _xml(f"<LocationConstraint {NAMESPACE}>{region}</LocationConstraint>")
            outcome.enumerations.append(
                Enumeration(
                    "s3-bucket-configuration",
                    "cloud_enumeration",
                    "Read the configuration of a bucket",
                )
            )
            return self._read_configuration(subresource, name, bucket)
        if method not in ("PUT", "DELETE"):
            raise _not_allowed()
        evidence = f"{method} {name}?{subresource}\n{decode_bytes(body, EVIDENCE_LIMIT)}"
        finding = _configuration_finding(subresource, body, evidence)
        if finding is not None:
            outcome.findings.append(finding)
        if method == "DELETE":
            store.configure(bucket, subresource, b"")
            del bucket.configuration[subresource]
            return Response(204, XML_TYPE, (), b"")
        if subresource == "policy":
            try:
                json.loads(body)
            except (ValueError, RecursionError):
                raise S3Error(
                    400,
                    "MalformedPolicy",
                    "Policies must be valid JSON and the first byte must be '{'",
                ) from None
        if not store.configure(bucket, subresource, body):
            raise _full()
        return Response(204 if subresource == "policy" else 200, XML_TYPE, (), b"")

    def _read_configuration(self, subresource: str, name: str, bucket: Bucket) -> Response:
        stored = bucket.configuration.get(subresource)
        if stored:
            return Response(
                200, "application/json" if subresource == "policy" else XML_TYPE, (), stored
            )
        if subresource == "acl":
            return self._access_control(bucket.public)
        if subresource in _EMPTY:
            return _xml(f"<{_EMPTY[subresource]} {NAMESPACE}/>")
        if subresource == "requestPayment":
            return _xml(
                f"<RequestPaymentConfiguration {NAMESPACE}><Payer>BucketOwner</Payer>"
                "</RequestPaymentConfiguration>"
            )
        code, message = _MISSING[subresource]
        raise S3Error(404, code, message, BucketName=name)

    def _access_control(self, public: bool) -> Response:
        schema = 'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"'
        everyone = (
            f'<Grant><Grantee {schema} xsi:type="Group">'
            "<URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee>"
            "<Permission>READ</Permission></Grant>"
            if public
            else ""
        )
        return _xml(
            f"<AccessControlPolicy {NAMESPACE}><Owner><ID>{self.owner}</ID></Owner>"
            f'<AccessControlList><Grant><Grantee {schema} xsi:type="CanonicalUser">'
            f"<ID>{self.owner}</ID></Grantee><Permission>FULL_CONTROL</Permission></Grant>"
            f"{everyone}</AccessControlList></AccessControlPolicy>"
        )

    def _list_versions(self, name: str, bucket: Bucket) -> Response:
        versions = "".join(
            f"<Version><Key>{escape(key)}</Key><VersionId>null</VersionId>"
            f"<IsLatest>true</IsLatest>{self._description(stored)}</Version>"
            for key, stored in sorted(bucket.objects.items())[:MAX_KEYS]
        )
        return _xml(
            f"<ListVersionsResult {NAMESPACE}><Name>{name}</Name><Prefix></Prefix>"
            f"<MaxKeys>{MAX_KEYS}</MaxKeys><IsTruncated>false</IsTruncated>{versions}"
            "</ListVersionsResult>"
        )

    @staticmethod
    def _description(stored: StoredObject) -> str:
        return (
            f"<LastModified>{_iso(stored.modified)}</LastModified>"
            f"<ETag>&quot;{stored.etag}&quot;</ETag><Size>{len(stored.data)}</Size>"
            "<StorageClass>STANDARD</StorageClass>"
        )

    def _list(self, name: str, bucket: Bucket, parameters: dict[str, str]) -> Response:
        second = parameters.get("list-type") == "2"
        prefix = parameters.get("prefix", "")
        delimiter = parameters.get("delimiter", "")
        limit = parameters.get("max-keys", "")
        maximum = min(int(limit), MAX_KEYS) if re.fullmatch(r"[0-9]{1,9}", limit) else MAX_KEYS
        after = parameters.get("start-after" if second else "marker", "")
        token = parameters.get("continuation-token", "")
        if token:
            try:
                after = base64.urlsafe_b64decode(token).decode()
            except (binascii.Error, ValueError):
                raise S3Error(
                    400, "InvalidArgument", "The continuation token provided is incorrect"
                ) from None

        def shown(text: str) -> str:
            encoded = parameters.get("encoding-type") == "url"
            return quote(text, safe="/") if encoded else escape(text)

        contents: list[str] = []
        prefixes: list[str] = []
        last = ""
        truncated = False
        for key, stored in sorted(bucket.objects.items()):
            if not key.startswith(prefix) or key <= after:
                continue
            common = ""
            if delimiter and delimiter in key[len(prefix) :]:
                common = key[: key.index(delimiter, len(prefix)) + len(delimiter)]
                if common in prefixes or common <= after:
                    last = key
                    continue
            if len(contents) + len(prefixes) >= maximum:
                truncated = maximum > 0
                break
            last = key
            if common:
                prefixes.append(common)
                continue
            contents.append(
                f"<Contents><Key>{shown(key)}</Key>{self._description(stored)}</Contents>"
            )
        following = ""
        if second:
            following = f"<KeyCount>{len(contents) + len(prefixes)}</KeyCount>"
        if truncated and second:
            encoded = base64.urlsafe_b64encode(last.encode()).decode()
            following += f"<NextContinuationToken>{encoded}</NextContinuationToken>"
        elif truncated:
            following += f"<NextMarker>{shown(last)}</NextMarker>"
        if parameters.get("encoding-type") == "url":
            following += "<EncodingType>url</EncodingType>"
        if delimiter:
            following += f"<Delimiter>{shown(delimiter)}</Delimiter>"
        groups = "".join(
            f"<CommonPrefixes><Prefix>{shown(item)}</Prefix></CommonPrefixes>" for item in prefixes
        )
        return _xml(
            f"<ListBucketResult {NAMESPACE}><Name>{name}</Name><Prefix>{shown(prefix)}</Prefix>"
            f"<MaxKeys>{maximum}</MaxKeys><IsTruncated>{str(truncated).lower()}</IsTruncated>"
            f"{following}{''.join(contents)}{groups}</ListBucketResult>",
            ("x-amz-bucket-region", self.region),
        )

    @staticmethod
    def _delete_objects(
        name: str, body: bytes, bucket: Bucket, store: Store, outcome: Outcome
    ) -> Response:
        keys = [unescape(key) for key in _KEY_ELEMENT.findall(decode_bytes(body))]
        if not keys or len(keys) > MAX_DELETE_KEYS:
            raise S3Error(
                400,
                "MalformedXML",
                "The XML you provided was not well-formed or did not validate against our "
                "published schema",
            )
        outcome.findings.append(
            Finding(
                "s3-object-delete",
                "data_destruction",
                "Deleted several objects at once",
                "high",
                f"{name}: {', '.join(keys)}",
            )
        )
        for key in keys:
            store.discard(bucket, key)
        deleted = "".join(f"<Deleted><Key>{escape(key)}</Key></Deleted>" for key in keys)
        return _xml(f"<DeleteResult {NAMESPACE}>{deleted}</DeleteResult>")

    # Objects

    def _object(
        self,
        request: HTTPRequest,
        body: bytes,
        name: str,
        key: str,
        store: Store,
        who: Identity,
        outcome: Outcome,
    ) -> Response:
        bucket = self._find(name, store, outcome)
        method = request.method
        parameters = _parameters(request.query)
        if len(key.encode(errors="replace")) > MAX_KEY_LENGTH:
            raise S3Error(400, "KeyTooLongError", "Your key is too long")
        if who.anonymous and not (bucket.public and method in ("GET", "HEAD")):
            raise access_denied()
        if "uploads" in parameters or "uploadId" in parameters:
            raise S3Error(
                501,
                "NotImplemented",
                "A header or query you provided implies functionality that is not implemented",
            )
        if method == "PUT":
            if "acl" in parameters or "tagging" in parameters:
                self._find_object(bucket, key)
                return Response(200, XML_TYPE, (), b"")
            return self._put(request, body, name, bucket, key, store, outcome)
        if method == "DELETE":
            outcome.findings.append(
                Finding(
                    "s3-object-delete",
                    "data_destruction",
                    "Deleted an object",
                    "medium",
                    f"{name}/{key}",
                )
            )
            store.discard(bucket, key)
            return Response(204, XML_TYPE, (), b"")
        if method not in ("GET", "HEAD"):
            raise _not_allowed()
        stored = self._find_object(bucket, key)
        if "acl" in parameters:
            return self._access_control(bucket.public)
        if "tagging" in parameters:
            return _xml(f"<Tagging {NAMESPACE}><TagSet/></Tagging>")
        response = self._content(request, stored)
        if method == "GET":
            outcome.downloaded = (f"{name}/{key}", stored.data)
        return response

    @staticmethod
    def _find_object(bucket: Bucket, key: str) -> StoredObject:
        stored = bucket.objects.get(key)
        if stored is None:
            raise S3Error(404, "NoSuchKey", "The specified key does not exist.", Key=key)
        return stored

    @staticmethod
    def _content(request: HTTPRequest, stored: StoredObject) -> Response:
        headers = [
            ("Last-Modified", formatdate(stored.modified, usegmt=True)),
            ("ETag", f'"{stored.etag}"'),
            ("Accept-Ranges", "bytes"),
            *stored.metadata,
        ]
        wanted = re.fullmatch(
            r"bytes=([0-9]{0,12})-([0-9]{0,12})", (request.header("range") or "").strip()
        )
        size = len(stored.data)
        if wanted is None or wanted.group(0) == "bytes=-":
            return Response(200, stored.content_type, tuple(headers), stored.data)
        first, final = wanted.groups()
        start = int(first) if first else max(0, size - int(final))
        end = min(int(final), size - 1) if first and final else size - 1
        if start > end:
            raise S3Error(416, "InvalidRange", "The requested range is not satisfiable")
        headers.append(("Content-Range", f"bytes {start}-{end}/{size}"))
        return Response(206, stored.content_type, tuple(headers), stored.data[start : end + 1])

    def _put(
        self,
        request: HTTPRequest,
        body: bytes,
        name: str,
        bucket: Bucket,
        key: str,
        store: Store,
        outcome: Outcome,
    ) -> Response:
        source = request.header("x-amz-copy-source")
        content_type = request.header("content-type")
        customer_key = request.header("x-amz-server-side-encryption-customer-algorithm")
        if customer_key is not None:
            outcome.findings.append(
                Finding(
                    "s3-customer-key-encryption",
                    "ransomware",
                    "Encrypted an object with a key that only the client holds",
                    "high",
                    f"{name}/{key} ({customer_key[:32]})",
                )
            )
        if source is not None:
            origin, _, path = unquote(source.partition("?")[0]).lstrip("/").partition("/")
            original = self._find_object(self._find(origin, store, outcome), path)
            body = original.data
            content_type = content_type or original.content_type
        else:
            outcome.uploaded = (f"{name}/{key}", content_type, body)
            note = detect_ransom_note([key, decode_bytes(body, EVIDENCE_LIMIT * 16)], "body")
            if note is not None:
                outcome.findings.append(
                    Finding(
                        "s3-ransom-note",
                        note.category,
                        "Stored a note that demands payment to return deleted data",
                        note.confidence,
                        f"{name}/{key}\n{note.evidence}",
                    )
                )
        metadata = tuple(
            (header.lower(), _header_text(value))
            for header, value in request.headers
            if header.lower().startswith("x-amz-meta-") or header.lower() in _COPIED_HEADERS
        )
        stored = StoredObject(
            data=body,
            modified=time.time(),
            content_type=_header_text(content_type or "binary/octet-stream"),
            metadata=metadata,
        )
        if not store.put(bucket, key, stored):
            raise _full()
        if source is not None:
            return _xml(
                f"<CopyObjectResult {NAMESPACE}><LastModified>{_iso(stored.modified)}"
                f"</LastModified><ETag>&quot;{stored.etag}&quot;</ETag></CopyObjectResult>"
            )
        return Response(200, XML_TYPE, (("ETag", f'"{stored.etag}"'),), b"")


def _configuration_finding(subresource: str, body: bytes, evidence: str) -> Finding | None:
    if subresource in _ACCESS_SETTINGS:
        return Finding(
            "s3-access-change",
            "configuration_change",
            "Changed who may access a bucket",
            "medium",
            evidence,
        )
    if subresource == "lifecycle" and b"Expiration" in body:
        return Finding(
            "s3-lifecycle-expiry",
            "data_destruction",
            "Set a rule that deletes the objects of a bucket",
            "medium",
            evidence,
        )
    if subresource == "versioning" and b"Suspended" in body:
        return Finding(
            "s3-versioning-suspended",
            "data_destruction",
            "Turned off the versioning that protects deleted objects",
            "medium",
            evidence,
        )
    return None


def _not_allowed() -> S3Error:
    return S3Error(
        405, "MethodNotAllowed", "The specified method is not allowed against this resource."
    )


def _full() -> S3Error:
    return S3Error(503, "SlowDown", "Please reduce your request rate.")
