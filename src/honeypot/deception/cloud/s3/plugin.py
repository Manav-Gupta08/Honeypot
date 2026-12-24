"""The S3 honeypot plugin."""

import base64
import hashlib
import secrets
import time
from urllib.parse import unquote

from honeypot.common.errors import PluginError
from honeypot.deception.auth import record_login
from honeypot.deception.cloud.common import DecoySecrets, report
from honeypot.deception.cloud.s3.api import S3API, Identity, S3Error
from honeypot.deception.cloud.s3.settings import S3Settings
from honeypot.deception.cloud.s3.signature import is_valid, old_key_id, read_payload, read_signature
from honeypot.deception.cloud.s3.store import Bucket, Store, StoredObject
from honeypot.deception.database.common import SourceStates
from honeypot.deception.web.http.profiles import Response
from honeypot.deception.web.http.server import HTTPRequest, HTTPServer
from honeypot.network.tcp import TCPConnection
from honeypot.plugins.base import (
    InteractionLevel,
    PluginCategory,
    PluginContext,
    PluginMetadata,
    ProtocolSpec,
)
from honeypot.plugins.network import NetworkHoneypot
from honeypot.sessions.canary import CanaryRegistry
from honeypot.sessions.manager import Session
from honeypot.telemetry.events import EventType, Transport

_CONTENT_TYPES = {
    "css": "text/css",
    "csv": "text/csv",
    "js": "application/javascript",
    "json": "application/json",
    "txt": "text/plain",
}


class S3Server(HTTPServer):
    """Serves the decoy buckets."""

    # Objects may hold anything, and their names look like any path.
    inspects_bodies = False

    def __init__(self, settings: S3Settings, canaries: CanaryRegistry, instance: str) -> None:
        super().__init__(settings)
        self.settings = settings
        self.api = S3API(settings.region, settings.account_id)
        self._canaries = canaries
        self._instance = instance
        self._secrets = {key.access_key_id: key.secret_access_key for key in settings.credentials}
        now = time.time()
        # Ages of the decoy data, the same for every source.
        self._created = {
            name: now - 86_400 * (200 + secrets.randbelow(400)) - secrets.randbelow(86_400)
            for name in settings.buckets
        }
        self._modified = {
            (name, key): now - 86_400 * (1 + secrets.randbelow(180)) - secrets.randbelow(86_400)
            for name, bucket in settings.buckets.items()
            for key in bucket.objects
        }
        self._states: SourceStates[Store] = SourceStates(
            lambda: Store(settings.storage_quota_bytes), settings.max_tracked_sources
        )

    # Responses

    def error(self, status: int) -> Response:
        return S3Error(
            status, "BadRequest", "An error occurred when parsing the HTTP request."
        ).response()

    def response_headers(self, response: Response, *, keep_alive: bool) -> list[tuple[str, str]]:
        return [
            ("x-amz-id-2", base64.b64encode(secrets.token_bytes(56)).decode()),
            ("x-amz-request-id", secrets.token_hex(8).upper()),
            *super().response_headers(response, keep_alive=keep_alive),
            ("Server", "AmazonS3"),
        ]

    # Decoy data

    def _store(self, source: str) -> Store:
        store = self._states.get(source)
        if not store.filled:
            store.filled = True
            self._fill(store, source)
        return store

    def _fill(self, store: Store, source: str) -> None:
        """Give a source its copy of the buckets, with credentials made for it."""
        decoys = DecoySecrets(
            self._canaries,
            prefix="s3",
            instance=self._instance,
            source=source,
            account=self.settings.account_id,
        )
        for name, bucket in self.settings.buckets.items():
            store.buckets[name] = Bucket(self._created[name], bucket.public)
            for key, text in bucket.objects.items():
                suffix = key.rsplit("/", 1)[-1].rpartition(".")[2]
                store.buckets[name].objects[key] = StoredObject(
                    data=decoys.fill(text).encode(),
                    modified=self._modified[name, key],
                    content_type=_CONTENT_TYPES.get(suffix, "binary/octet-stream"),
                )

    # Requests

    async def handle(self, request: HTTPRequest, session: Session) -> Response:
        received = self.record_request(request, session)
        store = self._store(session.source.ip)
        bucket, key = self._address(request, store)
        body = read_payload(request)
        name = f"{bucket}/{key}" if key else bucket
        if request.body_truncated:
            if request.method == "PUT" and key:
                self._record_file(
                    session,
                    EventType.FILE_UPLOADED,
                    name,
                    body,
                    request.header("content-type"),
                    truncated=True,
                )
            return S3Error(
                400,
                "EntityTooLarge",
                "Your proposed upload exceeds the maximum allowed size",
            ).response()
        try:
            who = self._authenticate(request, session, store, name)
        except S3Error as error:
            return error.response()
        outcome = self.api.handle(request, body, bucket, key, store, who)
        report(
            session,
            received,
            findings=outcome.findings,
            enumerations=outcome.enumerations,
            resource=name or "/",
        )
        if outcome.uploaded is not None:
            filename, content_type, data = outcome.uploaded
            self._record_file(session, EventType.FILE_UPLOADED, filename, data, content_type)
        if outcome.downloaded is not None:
            filename, data = outcome.downloaded
            self._record_file(session, EventType.FILE_DOWNLOADED, filename, data, None)
        return outcome.response

    @staticmethod
    def _address(request: HTTPRequest, store: Store) -> tuple[str, str]:
        """The bucket and key a request names, in its path or its host name."""
        path = unquote(request.path, errors="replace").removeprefix("/")
        host = (request.header("host") or "").lower()
        label, dot, rest = host.partition(".s3")
        if dot and label in store.buckets and rest[:1] in (".", "-", ":", ""):
            return label, path
        bucket, _, key = path.partition("/")
        return bucket, key

    def _authenticate(
        self, request: HTTPRequest, session: Session, store: Store, target: str
    ) -> Identity:
        signed = read_signature(request)
        if signed is None:
            authorization = request.header("authorization") or ""
            key_id = old_key_id(request)
            if key_id:
                self._record_login(session, "aws-sigv2", key_id, target, allowed=False)
            if authorization or key_id:
                raise S3Error(
                    400,
                    "InvalidRequest",
                    "The authorization mechanism you have provided is not supported. Please use "
                    "AWS4-HMAC-SHA256.",
                )
            return Identity()
        secret = self._secrets.get(signed.key_id)
        if secret is None and self.settings.accept_issued_keys:
            issued = self._canaries.issued(signed.key_id)
            secret = issued.secret if issued is not None else None
        allowed = secret is not None and is_valid(request, signed, secret)
        login = (session.session_id, signed.key_id)
        if not allowed or store.login != login:
            self._record_login(session, "aws-sigv4", signed.key_id, target, allowed=allowed)
        if secret is None:
            raise S3Error(
                403,
                "InvalidAccessKeyId",
                "The AWS Access Key Id you provided does not exist in our records.",
                AWSAccessKeyId=signed.key_id[:128],
            )
        if not allowed:
            raise S3Error(
                403,
                "SignatureDoesNotMatch",
                "The request signature we calculated does not match the signature you provided. "
                "Check your key and signing method.",
                AWSAccessKeyId=signed.key_id[:128],
            )
        store.login = login
        return Identity(signed.key_id)

    @staticmethod
    def _record_login(
        session: Session, method: str, key_id: str, target: str, *, allowed: bool
    ) -> None:
        record_login(session, method=method, username=key_id, target=target or "/", allowed=allowed)

    @staticmethod
    def _record_file(
        session: Session,
        event_type: EventType,
        name: str,
        data: bytes,
        content_type: str | None,
        *,
        truncated: bool = False,
    ) -> None:
        session.emit(
            event_type,
            {
                "filename": name,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "content_type": content_type,
                "truncated": truncated,
            },
            content=data if event_type is EventType.FILE_UPLOADED else None,
        )


class S3Honeypot(NetworkHoneypot):
    """S3 endpoint with decoy buckets."""

    metadata = PluginMetadata(
        id="s3",
        name="S3 honeypot",
        version="0.1.0",
        description=(
            "S3 compatible object storage with decoy buckets. It checks signatures, accepts the "
            "keys that other decoys hand out and recognises bucket enumeration, deletion, "
            "ransom notes and encryption with a client's key."
        ),
        category=PluginCategory.CLOUD,
        protocols=(ProtocolSpec(name="s3", transport=Transport.TCP, default_port=9000),),
        interaction_levels=frozenset({InteractionLevel.APPLICATION}),
        settings_model=S3Settings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, S3Settings):
            raise PluginError("S3 honeypot received settings of the wrong type")
        self._settings = context.settings
        self._server: S3Server | None = None

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.APPLICATION

    async def prepare(self) -> None:
        self._server = S3Server(self._settings, self.context.canaries, self.context.instance_name)

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        if self._server is None:
            raise PluginError("S3 honeypot is not prepared")
        await self._server(connection, session)
