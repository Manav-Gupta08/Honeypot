"""Services whose indicators are downloaded, so that they can be compared here.

Nothing that a honeypot saw is sent to them.
"""

import base64
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from honeypot.common.timeutil import format_timestamp
from honeypot.config.intelligence import (
    FeedConfig,
    IndicatorType,
    MISPConfig,
    OTXConfig,
    TAXIIConfig,
)
from honeypot.threat_intelligence import patterns
from honeypot.threat_intelligence.client import ServiceClient, ServiceError
from honeypot.threat_intelligence.credentials import read_secret
from honeypot.threat_intelligence.model import FeedIndicator, normalize

MAX_PAGES = 10_000
OTX_PAGE = 50
MISP_PAGE = 1_000
TAXII_PAGE = 1_000
TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"

_OTX_TYPES: dict[str, IndicatorType] = {
    "IPv4": "ip",
    "IPv6": "ip",
    "domain": "domain",
    "hostname": "domain",
    "URL": "url",
    "FileHash-SHA256": "sha256",
}
_MISP_TYPES: dict[str, tuple[IndicatorType | None, ...]] = {
    "ip-src": ("ip",),
    "ip-dst": ("ip",),
    "ip-src|port": ("ip", None),
    "ip-dst|port": ("ip", None),
    "domain": ("domain",),
    "hostname": ("domain",),
    "hostname|port": ("domain", None),
    "domain|ip": ("domain", "ip"),
    "url": ("url",),
    "sha256": ("sha256",),
    "filename|sha256": (None, "sha256"),
}


@dataclass
class Page:
    """One part of a download."""

    items: list[FeedIndicator] = field(default_factory=list)
    skipped: int = 0
    """Entries of kinds that are not used here."""
    cursor: str | None = None
    """Where the next download starts, if the feed can say so."""
    last: bool = False


class Feed:
    def __init__(self, config: FeedConfig) -> None:
        self.config = config
        self.name = config.name or config.type

    def pages(self, cursor: str | None, now: datetime) -> Iterator[Page]:
        """Download what changed since ``cursor``. Each step sends one request."""
        if isinstance(self.config, OTXConfig):
            return _otx(self.config, cursor, now)
        if isinstance(self.config, MISPConfig):
            return _misp(self.config, cursor, now)
        return _taxii(self.config, cursor, now)


def _otx(config: OTXConfig, cursor: str | None, now: datetime) -> Iterator[Page]:
    client = ServiceClient(
        config.url,
        {"X-OTX-API-KEY": read_secret(config.api_key_env, config.api_key_file)},
        timeout_seconds=config.timeout_seconds,
        ca_file=config.ca_file,
    )
    since = cursor or _naive(now - timedelta(days=config.max_age_days))
    for number in range(1, MAX_PAGES + 1):
        query = {"limit": str(OTX_PAGE), "page": str(number), "modified_since": since}
        data = _expect(client.request("/api/v1/pulses/subscribed", query).data)
        # Pulses changed during the download are fetched again the next time.
        page = Page(cursor=_naive(now))
        for pulse in _dicts(data.get("results")):
            identifier = _text(pulse.get("id"))
            reference = f"https://otx.alienvault.com/pulse/{identifier}" if identifier else None
            for item in _dicts(pulse.get("indicators")):
                kind = _OTX_TYPES.get(_text(item.get("type")))
                found = normalize(kind, _text(item.get("indicator"))) if kind else None
                if found is None:
                    page.skipped += 1
                    continue
                # Not every answer says whether an indicator is active.
                active = item.get("is_active")
                revoked = active is not None and not active
                page.items.append(
                    FeedIndicator(
                        found,
                        _text(pulse.get("name")) or "OTX pulse",
                        reference,
                        _time(item.get("expiration")),
                        revoked,
                    )
                )
        page.last = not data.get("next")
        yield page
        if page.last:
            return


def _misp(config: MISPConfig, cursor: str | None, now: datetime) -> Iterator[Page]:
    client = ServiceClient(
        config.url,
        {"Authorization": read_secret(config.api_key_env, config.api_key_file)},
        timeout_seconds=config.timeout_seconds,
        ca_file=config.ca_file,
    )
    since = cursor or str(int((now - timedelta(days=config.max_age_days)).timestamp()))
    body: dict[str, Any] = {
        "returnFormat": "json",
        "type": list(_MISP_TYPES),
        "to_ids": True,
        "enforceWarninglist": True,
        "limit": MISP_PAGE,
        # An event may be published long after its attributes were written.
        "publish_timestamp" if config.published else "timestamp": since,
    }
    if config.published:
        body["published"] = True
    base = config.url.rstrip("/")
    for number in range(1, MAX_PAGES + 1):
        reply = client.request("/attributes/restSearch", body={**body, "page": number})
        response = _expect(_expect(reply.data).get("response"))
        page = Page(cursor=str(int(now.timestamp())))
        attributes = list(_dicts(response.get("Attribute")))
        for attribute in attributes:
            event = attribute.get("Event")
            title = _text(event.get("info")) if isinstance(event, dict) else ""
            number_of_event = str(attribute.get("event_id", ""))
            reference = None
            if number_of_event.isascii() and number_of_event.isdigit():
                reference = f"{base}/events/view/{number_of_event}"
            kinds = _MISP_TYPES.get(_text(attribute.get("type")), ())
            values = _text(attribute.get("value")).split("|")
            found = [
                indicator
                for kind, value in zip(kinds, values, strict=False)
                if kind is not None and (indicator := normalize(kind, value)) is not None
            ]
            if not found:
                page.skipped += 1
            page.items += [
                FeedIndicator(item, title or "MISP attribute", reference) for item in found
            ]
        # Entries that the server left out count towards the size of a page.
        left_out = reply.headers.get("x-skipped-elements-count", "0")
        left = int(left_out[:9]) if left_out.isascii() and left_out.isdigit() else 0
        page.last = len(attributes) + left < MISP_PAGE
        yield page
        if page.last:
            return


def _taxii(config: TAXIIConfig, cursor: str | None, now: datetime) -> Iterator[Page]:
    headers = {"Accept": TAXII_MEDIA_TYPE}
    if config.secret_env is not None or config.secret_file is not None:
        secret = read_secret(config.secret_env, config.secret_file)
        headers["Authorization"] = (
            _basic(config.username, secret) if config.username is not None else f"Bearer {secret}"
        )
    client = ServiceClient(
        config.url, headers, timeout_seconds=config.timeout_seconds, ca_file=config.ca_file
    )
    since = cursor or format_timestamp(now - timedelta(days=config.max_age_days))
    query = {"match[type]": "indicator", "limit": str(TAXII_PAGE), "added_after": since}
    for _ in range(MAX_PAGES):
        reply = client.request("/objects/", query)
        data = _expect(reply.data)
        page = Page(cursor=since)
        for item in _dicts(data.get("objects")):
            if item.get("type") != "indicator":
                continue
            found = None
            if item.get("pattern_type", "stix") == "stix":
                found = patterns.indicators(_text(item.get("pattern")))
            if not found:
                page.skipped += 1
                continue
            title = _text(item.get("name")) or _text(item.get("id"))
            expires, revoked = _time(item.get("valid_until")), item.get("revoked") is True
            page.items += [
                FeedIndicator(indicator, title, None, expires, revoked) for indicator in found
            ]
        last = reply.headers.get("x-taxii-date-added-last")
        if last is not None and _time(last) is not None:
            page.cursor = since = last
        page.last = data.get("more") is not True
        yield page
        if page.last:
            return
        following = data.get("next")
        if isinstance(following, str) and following:
            query["next"] = following
        elif last is not None and query["added_after"] != last:
            query.pop("next", None)
            query["added_after"] = last
        else:
            raise ServiceError("the server announces more objects but not how to get them")


def _basic(username: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()


# The answers come from outside, so every field may be missing or have another type.


def _expect(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ServiceError("the answer does not have the expected form")
    return value


def _dicts(value: Any) -> Iterator[dict[str, Any]]:
    if isinstance(value, list):
        yield from (item for item in value if isinstance(item, dict))


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _time(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value)
        # OTX leaves the time zone out and means UTC.
        return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
    except (TypeError, ValueError, OverflowError):
        return None


def _naive(value: datetime) -> str:
    return value.astimezone(UTC).replace(tzinfo=None, microsecond=0).isoformat()
