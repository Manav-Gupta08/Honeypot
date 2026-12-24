"""Indicators, and what services say about them."""

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict

from honeypot.config.intelligence import IndicatorType

MAX_VALUE = 2048

_SHA256 = re.compile(r"[0-9a-f]{64}")
_DOMAIN = re.compile(r"(?=.{4,253}\Z)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}")


@dataclass(frozen=True, order=True)
class Indicator:
    type: IndicatorType
    value: str


def normalize(kind: IndicatorType, value: str) -> Indicator | None:
    """The indicator in the one form it is stored and compared in. None if it is invalid."""
    value = value.strip()
    if not value or len(value) > MAX_VALUE:
        return None
    if kind == "ip":
        try:
            return Indicator("ip", str(ipaddress.ip_address(value)))
        except ValueError:
            return None
    if kind == "sha256":
        value = value.lower()
        return Indicator("sha256", value) if _SHA256.fullmatch(value) else None
    if kind == "domain":
        value = value.lower().rstrip(".")
        return Indicator("domain", value) if _DOMAIN.fullmatch(value) else None
    try:
        parts = urlsplit(value)
        host = parts.hostname
    except ValueError:
        return None
    if not parts.scheme or not host:
        return None
    return Indicator("url", urlunsplit(parts._replace(netloc=parts.netloc.lower())))


def recognize(value: str) -> Indicator | None:
    """The indicator that a value typed by a person stands for."""
    kinds: tuple[IndicatorType, ...] = ("sha256", "ip", "url", "domain")
    for kind in kinds:
        found = normalize(kind, value)
        if found is not None:
            return found
    return None


Opinion = Literal["malicious", "suspicious", "harmless", "unknown"]


class Answer(BaseModel):
    """What one service says about one indicator. This is its opinion, not a fact."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    provider: str
    type: IndicatorType
    value: str
    opinion: Opinion
    summary: str
    reference: str | None = None
    details: dict[str, Any] = {}
    fetched_at: datetime


@dataclass(frozen=True)
class FeedIndicator:
    """An indicator from a downloaded feed."""

    indicator: Indicator
    title: str
    reference: str | None = None
    expires: datetime | None = None
    revoked: bool = False
