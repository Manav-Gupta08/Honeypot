"""The clients of the threat intelligence services, against a local stand-in."""

import base64
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from honeypot.common.timeutil import format_timestamp
from honeypot.config.intelligence import (
    AbuseIPDBConfig,
    GreyNoiseConfig,
    IndicatorType,
    MISPConfig,
    OTXConfig,
    TAXIIConfig,
    VirusTotalConfig,
)
from honeypot.threat_intelligence import client as client_module
from honeypot.threat_intelligence import feeds as feeds_module
from honeypot.threat_intelligence.client import RateLimitedError, ServiceClient, ServiceError
from honeypot.threat_intelligence.feeds import Feed, Page
from honeypot.threat_intelligence.lookups import LookupService
from honeypot.threat_intelligence.model import Answer, Indicator
from tests.intelligence import FakeService, Reply, Request, fake_service

SHA = "e" * 64
KEY = "not-a-real-key"
NOW = datetime.now(UTC)
LATER = NOW + timedelta(days=30)


@pytest.fixture(autouse=True)
def key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SERVICE_KEY", KEY)


def _keyed(url: str) -> dict[str, Any]:
    return {"api_key_env": "SERVICE_KEY", "url": url, "timeout_seconds": 5}


# Lookups


def _virustotal(
    reply: Reply, kind: IndicatorType = "ip", value: str = "9.9.9.9"
) -> tuple[Answer, Request]:
    with fake_service(lambda request: reply) as service:
        config = VirusTotalConfig(
            share=("ip", "domain", "url", "sha256"), **_keyed(f"{service.url}/api/v3")
        )
        answer = LookupService(config).look_up(Indicator(kind, value), NOW)
    return answer, service.requests[0]


def _analysed(stats: dict[str, int], label: str | None = None) -> Reply:
    attributes: dict[str, Any] = {"last_analysis_stats": stats}
    if label is not None:
        attributes["popular_threat_classification"] = {"suggested_threat_label": label}
    return Reply({"data": {"attributes": attributes}})


def test_virustotal_knows_a_file() -> None:
    reply = _analysed(
        {"malicious": 40, "suspicious": 1, "harmless": 0, "undetected": 20, "failure": 3},
        "trojan.mirai",
    )
    answer, request = _virustotal(reply, "sha256", SHA)
    assert request.path == f"/api/v3/files/{SHA}"
    assert request.headers["x-apikey"] == KEY
    assert answer.opinion == "malicious"
    assert answer.summary == "40 of 61 engines call it malicious, 1 suspicious; trojan.mirai"
    assert answer.reference == f"https://www.virustotal.com/gui/file/{SHA}"


@pytest.mark.parametrize(
    ("kind", "value", "path"),
    [
        ("ip", "9.9.9.9", "/api/v3/ip_addresses/9.9.9.9"),
        ("domain", "a.example", "/api/v3/domains/a.example"),
        (
            "url",
            "http://a.example/?a=>>>",
            "/api/v3/urls/"
            + base64.urlsafe_b64encode(b"http://a.example/?a=>>>").decode().rstrip("="),
        ),
    ],
)
def test_virustotal_paths(kind: IndicatorType, value: str, path: str) -> None:
    _, request = _virustotal(_analysed({"malicious": 0}), kind, value)
    assert request.path == path


@pytest.mark.parametrize(
    ("stats", "opinion"),
    [
        ({"malicious": 3}, "malicious"),
        ({"malicious": 1}, "suspicious"),
        ({"suspicious": 1}, "suspicious"),
        ({"harmless": 60}, "unknown"),
    ],
)
def test_virustotal_opinions(stats: dict[str, int], opinion: str) -> None:
    assert _virustotal(_analysed(stats))[0].opinion == opinion


def test_virustotal_does_not_know_everything() -> None:
    answer, _ = _virustotal(Reply({"error": {"code": "NotFoundError"}}, 404))
    assert (answer.opinion, answer.summary) == ("unknown", "not known to the service")


@pytest.mark.parametrize("data", [[], {}, {"data": 1}, {"data": {"attributes": {"x": []}}}, None])
def test_unexpected_answers_of_virustotal_are_harmless(data: Any) -> None:
    assert _virustotal(Reply(data))[0].opinion == "unknown"


def _abuseipdb(data: Any) -> tuple[Answer, Request]:
    with fake_service(lambda request: Reply(data)) as service:
        config = AbuseIPDBConfig(share=("ip",), max_age_days=60, **_keyed(service.url))
        answer = LookupService(config).look_up(Indicator("ip", "2620:fe::fe"), NOW)
    return answer, service.requests[0]


def test_abuseipdb() -> None:
    answer, request = _abuseipdb(
        {
            "data": {
                "abuseConfidenceScore": 100,
                "totalReports": 12,
                "numDistinctUsers": 7,
                "usageType": "Data Center/Web Hosting/Transit",
                "isTor": True,
                "isWhitelisted": None,
            }
        }
    )
    assert request.path == "/check"
    assert request.query == {"ipAddress": "2620:fe::fe", "maxAgeInDays": "60"}
    assert request.headers["key"] == KEY
    assert request.headers["accept"] == "application/json"
    assert answer.opinion == "malicious"
    assert answer.summary == (
        "abuse confidence 100%, 12 report(s) by 7 user(s); "
        "Data Center/Web Hosting/Transit; Tor exit"
    )


@pytest.mark.parametrize(("percent", "opinion"), [(0, "unknown"), (25, "suspicious")])
def test_abuseipdb_opinions(percent: int, opinion: str) -> None:
    assert _abuseipdb({"data": {"abuseConfidenceScore": percent}})[0].opinion == opinion


def test_abuseipdb_without_a_score_is_an_error() -> None:
    with pytest.raises(ServiceError, match="expected form"):
        _abuseipdb({"data": {}})


def _greynoise(reply: Reply) -> tuple[Answer, list[Request]]:
    with fake_service(lambda request: reply) as service:
        config = GreyNoiseConfig(share=("ip",), **_keyed(f"{service.url}/v3/community"))
        answer = LookupService(config).look_up(Indicator("ip", "9.9.9.9"), NOW)
    return answer, service.requests


def test_greynoise() -> None:
    answer, requests = _greynoise(
        Reply(
            {
                "ip": "9.9.9.9",
                "noise": True,
                "riot": False,
                "classification": "malicious",
                "name": "unknown",
                "link": "https://viz.greynoise.io/ip/9.9.9.9",
            }
        )
    )
    assert requests[0].path == "/v3/community/9.9.9.9"
    assert requests[0].headers["key"] == KEY
    assert (answer.opinion, answer.summary) == (
        "malicious",
        "scans the internet; classified as malicious",
    )


def test_greynoise_knows_common_services() -> None:
    data = {"noise": False, "riot": True, "classification": "benign", "name": "A resolver"}
    answer, _ = _greynoise(Reply({**data, "link": "javascript:alert(1)"}))
    assert answer.opinion == "harmless"
    assert answer.reference is None


def test_greynoise_has_not_seen_everything() -> None:
    answer, _ = _greynoise(Reply({"noise": False, "riot": False, "message": "none"}, 404))
    assert answer.summary == "not seen scanning the internet"


def test_greynoise_is_not_asked_about_ipv6() -> None:
    service = LookupService(GreyNoiseConfig(share=("ip",), **_keyed("https://a.example")))
    assert service.accepts(Indicator("ip", "9.9.9.9"))
    assert not service.accepts(Indicator("ip", "2620:fe::fe"))


def test_only_shared_kinds_are_sent() -> None:
    with fake_service(lambda request: Reply({})) as service:
        lookup = LookupService(VirusTotalConfig(share=("sha256",), **_keyed(service.url)))
        assert not lookup.accepts(Indicator("ip", "9.9.9.9"))
        with pytest.raises(ServiceError, match="may not be sent"):
            lookup.look_up(Indicator("ip", "9.9.9.9"), NOW)
    assert service.requests == []


# The HTTP client


def _request(reply: Reply) -> Any:
    with fake_service(lambda request: reply) as service:
        return ServiceClient(service.url, {"Key": KEY}, timeout_seconds=2).request("/x")


@pytest.mark.parametrize(
    ("reply", "message"),
    [
        (Reply({}, 401), "refused the credentials"),
        (Reply({}, 403), "refused the credentials"),
        (Reply({}, 404), "HTTP 404"),
        (Reply({}, 500), "HTTP 500"),
        (Reply(raw=b"<html>"), "not valid JSON"),
        (Reply(raw=b"[" * 200_000), "not valid JSON"),
    ],
)
def test_errors_are_explained_without_the_key(reply: Reply, message: str) -> None:
    with pytest.raises(ServiceError, match=message) as caught:
        _request(reply)
    assert KEY not in str(caught.value)


@pytest.mark.parametrize(
    ("header", "seconds"),
    [("120", 120.0), ("99999999", 86_400.0), ("soon", 300.0), (None, 300.0)],
)
def test_a_service_can_ask_for_a_pause(header: str | None, seconds: float) -> None:
    headers = {"Retry-After": header} if header is not None else {}
    with pytest.raises(RateLimitedError) as caught:
        _request(Reply({}, 429, headers))
    assert caught.value.pause_seconds == seconds


def test_redirects_are_not_followed() -> None:
    with (
        fake_service(lambda request: Reply({})) as other,
        pytest.raises(ServiceError, match="redirects elsewhere"),
    ):
        _request(Reply({}, 302, {"Location": f"{other.url}/steal"}))
    assert other.requests == []


def test_large_answers_are_cut_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_module, "MAX_ANSWER_BYTES", 1000)
    with pytest.raises(ServiceError, match="too large"):
        _request(Reply("x" * 200_000))


def test_nobody_listening_is_an_error() -> None:
    with fake_service(lambda request: Reply({})) as service:
        url = service.url
    with pytest.raises(ServiceError, match="cannot reach"):
        ServiceClient(url, {}, timeout_seconds=2).request("/")


def test_the_sensor_is_not_named_in_requests() -> None:
    with fake_service(lambda request: Reply({})) as service:
        ServiceClient(service.url, {}).request("/")
    assert "honeypot" not in str(service.requests[0].headers).lower()


# Feeds


def _pages(feed: Feed, cursor: str | None = None) -> list[Page]:
    pages = list(feed.pages(cursor, NOW))
    assert [page.last for page in pages] == [False] * (len(pages) - 1) + [True]
    return pages


def _values(pages: list[Page]) -> list[str]:
    return [item.indicator.value for page in pages for item in page.items]


def test_otx() -> None:
    def answer(request: Request) -> Reply:
        number = int(request.query["page"])
        items: list[dict[str, Any]] = [
            {"type": "IPv4", "indicator": f"9.9.9.{number}", "is_active": 1},
            {"type": "hostname", "indicator": "A.Example", "expiration": LATER.isoformat()},
            {"type": "FileHash-MD5", "indicator": "abc"},
            {"type": "domain", "indicator": "old.example", "is_active": 0},
        ]
        pulse = {"id": "77", "name": "Botnet", "indicators": items}
        return Reply({"results": [pulse], "next": "http://other.example/" if number < 2 else None})

    with fake_service(answer) as service:
        pages = _pages(Feed(OTXConfig(max_age_days=10, **_keyed(service.url))))
    assert _values(pages) == [
        "9.9.9.1", "a.example", "old.example", "9.9.9.2", "a.example", "old.example",
    ]  # fmt: skip
    first, second, third = pages[0].items
    assert first.title == "Botnet"
    assert first.reference == "https://otx.alienvault.com/pulse/77"
    assert second.expires is not None
    assert third.revoked
    assert not first.revoked
    assert pages[0].skipped == 1
    request = service.requests[0]
    assert request.path == "/api/v1/pulses/subscribed"
    assert request.headers["x-otx-api-key"] == KEY
    since = datetime.fromisoformat(request.query["modified_since"]).replace(tzinfo=UTC)
    assert abs(since - (NOW - timedelta(days=10))) < timedelta(seconds=2)


def test_misp(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(feeds_module, "MISP_PAGE", 2)

    def attribute(kind: str, value: str) -> dict[str, Any]:
        return {"type": kind, "value": value, "event_id": "5", "Event": {"info": "Campaign"}}

    answers = [
        # The server left one entry out, so this page is full although it looks short.
        Reply(
            {"response": {"Attribute": [attribute("ip-dst|port", "9.9.9.9|443")]}},
            headers={"X-Skipped-Elements-Count": "1"},
        ),
        Reply(
            {
                "response": {
                    "Attribute": [
                        attribute("domain|ip", "a.example|9.9.9.8"),
                        attribute("filename|sha256", f"bot.exe|{SHA}"),
                    ]
                }
            }
        ),
        Reply({"response": {"Attribute": [attribute("md5", "x")]}}),
    ]
    with fake_service(lambda request: answers[request.body["page"] - 1]) as service:
        pages = _pages(Feed(MISPConfig(**_keyed(service.url + "/"))), "1700")
    assert _values(pages) == ["9.9.9.9", "a.example", "9.9.9.8", SHA]
    assert pages[0].items[0].title == "Campaign"
    assert pages[0].items[0].reference == f"{service.url}/events/view/5"
    assert pages[2].skipped == 1
    request = service.requests[0]
    assert (request.method, request.path) == ("POST", "/attributes/restSearch")
    assert request.headers["authorization"] == KEY
    assert request.body["publish_timestamp"] == "1700"
    assert request.body["to_ids"] is True
    assert request.body["published"] is True


def _indicator(pattern: str, **more: Any) -> dict[str, Any]:
    return {"type": "indicator", "id": "indicator--1", "pattern": pattern, "pattern_type": "stix",
            **more}  # fmt: skip


def _taxii(
    replies: list[Reply], cursor: str | None = None, **settings: Any
) -> tuple[list[Page], FakeService]:
    remaining = iter(replies)
    with fake_service(lambda request: next(remaining)) as service:
        config = TAXIIConfig(url=f"{service.url}/api/collections/c1/", **settings)
        return _pages(Feed(config), cursor), service


def test_taxii() -> None:
    last, cursor = format_timestamp(LATER), format_timestamp(NOW)
    pages, service = _taxii(
        [
            Reply(
                {
                    "more": True,
                    "next": "abc",
                    "objects": [
                        _indicator("[ipv4-addr:value = '9.9.9.9']", name="Server"),
                        _indicator("[url:value = 'http://a.example/x']", revoked=True),
                        _indicator("rule x { condition: true }", pattern_type="yara"),
                        {"type": "malware"},
                    ],
                }
            ),
            Reply(
                {"objects": [_indicator("[domain-name:value = 'a.example']")]},
                headers={"X-TAXII-Date-Added-Last": last},
            ),
        ],
        cursor=cursor,
        username="reader",
        secret_env="SERVICE_KEY",
    )
    assert _values(pages) == ["9.9.9.9", "http://a.example/x", "a.example"]
    assert pages[0].items[0].title == "Server"
    assert pages[0].items[1].revoked
    assert pages[0].skipped == 1
    assert pages[1].cursor == last
    first, second = service.requests
    assert first.path == "/api/collections/c1/objects/"
    assert first.query["added_after"] == cursor
    assert first.query["match[type]"] == "indicator"
    assert first.headers["accept"] == "application/taxii+json;version=2.1"
    expected = base64.b64encode(f"reader:{KEY}".encode()).decode()
    assert first.headers["authorization"] == f"Basic {expected}"
    assert second.query == {**first.query, "next": "abc"}


def test_taxii_servers_may_page_by_time() -> None:
    last = format_timestamp(LATER)
    _, service = _taxii(
        [Reply({"more": True}, headers={"X-TAXII-Date-Added-Last": last}), Reply({})],
        secret_env="SERVICE_KEY",
    )
    assert service.requests[1].query["added_after"] == last
    assert service.requests[0].headers["authorization"] == f"Bearer {KEY}"


def test_a_taxii_server_cannot_keep_the_client_busy() -> None:
    with pytest.raises(ServiceError, match="not how to get them"):
        _taxii([Reply({"more": True, "objects": []})])


def test_a_public_collection_needs_no_secret() -> None:
    _, service = _taxii([Reply({})])
    assert "authorization" not in service.requests[0].headers


@pytest.mark.parametrize("data", [[], "text", None, 3])
def test_unexpected_answers_of_feeds_are_errors(data: Any) -> None:
    with fake_service(lambda request: Reply(data)) as service:
        for feed in (
            Feed(OTXConfig(**_keyed(service.url))),
            Feed(MISPConfig(**_keyed(service.url))),
            Feed(TAXIIConfig(url=service.url)),
        ):
            with pytest.raises(ServiceError, match="expected form"):
                list(feed.pages(None, NOW))


def test_a_key_file_is_used(tmp_path: Path) -> None:
    path = tmp_path / "key"
    path.write_text("key-in-a-file\n")
    with fake_service(lambda request: Reply({"results": []})) as service:
        _pages(Feed(OTXConfig(api_key_file=path, url=service.url)))
    assert service.requests[0].headers["x-otx-api-key"] == "key-in-a-file"
