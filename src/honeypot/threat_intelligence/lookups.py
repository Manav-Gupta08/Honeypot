"""Services that answer questions about one indicator.

Asking tells the service that somebody saw the indicator. Files are only looked up by
their hash; their content never leaves the quarantine.
"""

import base64
from datetime import datetime
from typing import Any
from urllib.parse import quote

from honeypot.config.intelligence import (
    AbuseIPDBConfig,
    GreyNoiseConfig,
    LookupConfig,
    VirusTotalConfig,
)
from honeypot.threat_intelligence.client import ServiceClient, ServiceError
from honeypot.threat_intelligence.credentials import read_secret
from honeypot.threat_intelligence.model import Answer, Indicator, Opinion

MAX_TEXT = 200

_Result = tuple[Opinion, str, str | None, dict[str, Any]]


class LookupService:
    def __init__(self, config: LookupConfig) -> None:
        self.config = config
        self.name = config.name or config.type
        self._client: ServiceClient | None = None

    def accepts(self, indicator: Indicator) -> bool:
        """Whether the service knows this kind and may be sent it."""
        if isinstance(self.config, GreyNoiseConfig) and ":" in indicator.value:
            return False  # It only knows IPv4 addresses.
        return indicator.type in self.config.share

    def look_up(self, indicator: Indicator, now: datetime) -> Answer:
        """Ask the service. Raises :class:`ServiceError` if it gives no answer."""
        if not self.accepts(indicator):
            raise ServiceError(f"{self.name} may not be sent this kind of indicator")
        opinion, summary, reference, details = self._ask(indicator)
        return Answer(
            provider=self.name,
            type=indicator.type,
            value=indicator.value,
            opinion=opinion,
            summary=summary,
            reference=reference,
            details=details,
            fetched_at=now,
        )

    def _ask(self, indicator: Indicator) -> _Result:
        config = self.config
        if isinstance(config, VirusTotalConfig):
            return _virustotal(self._connect("x-apikey"), indicator)
        if isinstance(config, AbuseIPDBConfig):
            return _abuseipdb(self._connect("Key"), indicator, config.max_age_days)
        return _greynoise(self._connect("key"), indicator)

    def _connect(self, header: str) -> ServiceClient:
        if self._client is None:
            config: VirusTotalConfig | AbuseIPDBConfig | GreyNoiseConfig = self.config
            key = read_secret(config.api_key_env, config.api_key_file)
            self._client = ServiceClient(
                config.url,
                {header: key},
                timeout_seconds=config.timeout_seconds,
                ca_file=config.ca_file,
            )
        return self._client


def _virustotal(client: ServiceClient, indicator: Indicator) -> _Result:
    path, page = {
        "ip": ("ip_addresses", "ip-address"),
        "domain": ("domains", "domain"),
        "sha256": ("files", "file"),
        "url": ("urls", None),
    }[indicator.type]
    name = quote(indicator.value, safe="")
    if indicator.type == "url":
        name = base64.urlsafe_b64encode(indicator.value.encode()).decode().rstrip("=")
    reference = f"https://www.virustotal.com/gui/{page}/{name}" if page else None
    reply = client.request(f"/{path}/{name}", missing_is_answer=True)
    if reply.status == 404:
        return "unknown", "not known to the service", None, {}
    attributes = _dict(_dict(_dict(reply.data).get("data")).get("attributes"))
    stats = _dict(attributes.get("last_analysis_stats"))
    if not stats:
        return "unknown", "known, but not examined", reference, {}
    counts = {str(key)[:40]: _int(count) for key, count in list(stats.items())[:20]}
    malicious, suspicious = counts.get("malicious", 0), counts.get("suspicious", 0)
    # Engines that do not support a file or failed on it gave no opinion.
    voted = sum(counts.get(key, 0) for key in ("malicious", "suspicious", "harmless", "undetected"))
    label = _text(
        _dict(attributes.get("popular_threat_classification")).get("suggested_threat_label")
    )
    summary = f"{malicious} of {voted} engines call it malicious"
    if suspicious:
        summary += f", {suspicious} suspicious"
    if label:
        summary += f"; {label}"
    opinion: Opinion = "unknown"
    if malicious >= 3:
        opinion = "malicious"
    elif malicious or suspicious:
        opinion = "suspicious"
    return opinion, summary, reference, {"engines": counts, "label": label}


def _abuseipdb(client: ServiceClient, indicator: Indicator, max_age_days: int) -> _Result:
    reply = client.request(
        "/check", {"ipAddress": indicator.value, "maxAgeInDays": str(max_age_days)}
    )
    data = _dict(_dict(reply.data).get("data"))
    if "abuseConfidenceScore" not in data:
        raise ServiceError("the answer does not have the expected form")
    percent = _int(data["abuseConfidenceScore"])
    reports, users = _int(data.get("totalReports")), _int(data.get("numDistinctUsers"))
    details = {
        "abuse_confidence": percent,
        "reports": reports,
        "reporters": users,
        "last_reported": _text(data.get("lastReportedAt")),
        "usage": _text(data.get("usageType")),
        "provider": _text(data.get("isp")),
        "country": _text(data.get("countryCode")),
        "tor": data.get("isTor") is True,
        "whitelisted": data.get("isWhitelisted") is True,
    }
    summary = f"abuse confidence {percent}%, {reports} report(s) by {users} user(s)"
    if details["usage"]:
        summary += f"; {details['usage']}"
    if details["tor"]:
        summary += "; Tor exit"
    opinion: Opinion = "unknown"
    if percent >= 75:
        opinion = "malicious"
    elif percent >= 25:
        opinion = "suspicious"
    reference = f"https://www.abuseipdb.com/check/{quote(indicator.value, safe='')}"
    return opinion, summary, reference, details


def _greynoise(client: ServiceClient, indicator: Indicator) -> _Result:
    reply = client.request(f"/{quote(indicator.value, safe='')}", missing_is_answer=True)
    if reply.status == 404:
        return "unknown", "not seen scanning the internet", None, {}
    data = _dict(reply.data)
    if not isinstance(data.get("noise"), bool) or not isinstance(data.get("riot"), bool):
        raise ServiceError("the answer does not have the expected form")
    name, classification = _text(data.get("name")), _text(data.get("classification"))
    details = {
        "noise": data["noise"],
        "riot": data["riot"],
        "classification": classification,
        "name": name,
        "last_seen": _text(data.get("last_seen")),
    }
    parts = []
    if data["noise"]:
        parts.append("scans the internet")
    if data["riot"]:
        parts.append("belongs to a common business service")
    if classification:
        parts.append(f"classified as {classification}")
    if name and name != "unknown":
        parts.append(name)
    opinions: dict[str, Opinion] = {
        "malicious": "malicious",
        "suspicious": "suspicious",
        "benign": "harmless",
    }
    link = _text(data.get("link"))
    return (
        opinions.get(classification, "unknown"),
        "; ".join(parts) or "nothing known",
        link if link.startswith("https://") else None,
        details,
    )


# The answers come from outside, so every field may be missing or have another type.


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _int(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int | float) or value != value:
        return 0
    return int(max(min(value, 10**12), -(10**12)))


def _text(value: Any) -> str:
    return value[:MAX_TEXT] if isinstance(value, str) else ""
