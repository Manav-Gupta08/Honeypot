"""Every regular expression that sees attacker input must run in linear time.

The adversarial inputs repeat fragments of each pattern so that a pattern with nested
or overlapping quantifiers would backtrack catastrophically. A linear pattern finishes
each search in a few milliseconds; a backtracking one takes seconds or longer.
"""

import re
import time
from collections.abc import Iterator
from typing import Any

import pytest

from honeypot.analysis import classification as analysis_classification
from honeypot.analysis import shell as analysis_shell
from honeypot.collection import quarantine
from honeypot.deception.cloud import common as cloud_common
from honeypot.deception.cloud import containers as cloud_containers
from honeypot.deception.cloud.docker import api as docker_api
from honeypot.deception.cloud.docker import engine as docker_engine
from honeypot.deception.cloud.kubernetes import cluster as kubernetes_cluster
from honeypot.deception.cloud.kubernetes import documents as kubernetes_documents
from honeypot.deception.cloud.kubernetes import settings as kubernetes_settings
from honeypot.deception.cloud.metadata import services as metadata_services
from honeypot.deception.cloud.s3 import api as s3_api
from honeypot.deception.cloud.s3 import settings as s3_settings
from honeypot.deception.cloud.s3 import signature as s3_signature
from honeypot.deception.files.smb import files as smb_files
from honeypot.deception.files.smb import rpc as smb_rpc
from honeypot.deception.files.smb import settings as smb_settings
from honeypot.deception.ics import profile as ics_profile
from honeypot.deception.ics.s7comm import codec as s7comm_codec
from honeypot.deception.infrastructure.dns import zone
from honeypot.deception.iot import common as iot_common
from honeypot.deception.iot.coap import rules as coap_rules
from honeypot.deception.iot.mqtt import rules as mqtt_rules
from honeypot.deception.iot.upnp import plugin as upnp_plugin
from honeypot.deception.iot.upnp import rules as upnp_rules
from honeypot.deception.iot.web import exploits as device_exploits
from honeypot.deception.mail import mailbox as mail_mailbox
from honeypot.deception.mail import message as mail_message
from honeypot.deception.mail.imap import parser as imap_parser
from honeypot.deception.mail.imap import plugin as imap_plugin
from honeypot.deception.mail.pop3 import plugin as pop3_plugin
from honeypot.deception.mail.smtp import plugin as smtp_plugin
from honeypot.deception.remote.ftp import plugin as ftp_plugin
from honeypot.deception.remote.ssh import server as ssh_server
from honeypot.deception.remote.vnc import rfb as vnc_rfb
from honeypot.deception.shell import arithmetic, parser
from honeypot.deception.shell import shell as shell_module
from honeypot.deception.shell.commands import builtins
from honeypot.deception.system import profile
from honeypot.deception.web import detection, forms
from honeypot.deception.web.detection import RequestView, detect
from honeypot.deception.web.http import server
from honeypot.malware_analysis import analyzer as malware_analyzer
from honeypot.malware_analysis import identify as malware_identify
from honeypot.malware_analysis import indicators as malware_indicators
from honeypot.sessions import canary
from honeypot.threat_intelligence import model as intelligence_model
from honeypot.threat_intelligence import patterns as intelligence_patterns

LENGTH = 20_000
BUDGET_SECONDS = 0.5

_GENERIC = [
    "a",
    "0",
    " ",
    "\t",
    "/",
    "../",
    "..%2f",
    "%25",
    "'",
    '"',
    "<",
    "<a ",
    "=",
    "a=",
    "(",
    "${",
    "${a:",
    "{{",
    "{%",
    "--",
    ";",
    "|",
    "\\",
    "\\x",
    "&#",
    "@",
    ":",
    "//",
    "on",
    "<?",
]


def _collect(value: Any, found: dict[str, re.Pattern[Any]], name: str) -> None:
    if isinstance(value, re.Pattern):
        found.setdefault(name, value)
        return
    pattern = getattr(value, "pattern", getattr(value, "path", None))
    if isinstance(pattern, re.Pattern):
        found.setdefault(f"{name}:{getattr(value, 'id', getattr(value, 'rule_id', ''))}", pattern)
        return
    if isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _collect(item, found, f"{name}[{index}]")


def _patterns() -> dict[str, re.Pattern[Any]]:
    found: dict[str, re.Pattern[Any]] = {}
    modules = (
        detection,
        forms,
        server,
        arithmetic,
        parser,
        shell_module,
        builtins,
        profile,
        ftp_plugin,
        smtp_plugin,
        mail_message,
        mail_mailbox,
        imap_parser,
        imap_plugin,
        pop3_plugin,
        ssh_server,
        zone,
        smb_files,
        smb_rpc,
        smb_settings,
        vnc_rfb,
        iot_common,
        mqtt_rules,
        coap_rules,
        upnp_plugin,
        upnp_rules,
        device_exploits,
        ics_profile,
        s7comm_codec,
        canary,
        cloud_common,
        cloud_containers,
        docker_api,
        docker_engine,
        kubernetes_cluster,
        kubernetes_documents,
        kubernetes_settings,
        metadata_services,
        s3_api,
        s3_settings,
        s3_signature,
        malware_analyzer,
        malware_identify,
        malware_indicators,
        quarantine,
        analysis_classification,
        analysis_shell,
        intelligence_model,
        intelligence_patterns,
    )
    for module in modules:
        for attribute, value in vars(module).items():
            if attribute.startswith("__"):
                continue
            label = module.__name__.removeprefix("honeypot.").removeprefix("deception.")
            _collect(value, found, f"{label}.{attribute}")
    return found


PATTERNS = _patterns()


def _fragments(pattern: re.Pattern[Any]) -> Iterator[str]:
    source = pattern.pattern if isinstance(pattern.pattern, str) else pattern.pattern.decode()
    words = {word for word in re.findall(r"[A-Za-z0-9_]{2,}", source) if len(word) < 20}
    yield from _GENERIC
    for word in sorted(words):
        yield word
        yield word + " "
        yield word + "("
        yield word + "="


def _inputs(pattern: re.Pattern[Any]) -> Iterator[str]:
    for fragment in _fragments(pattern):
        repeated = (fragment * (LENGTH // len(fragment) + 1))[:LENGTH]
        yield repeated
        yield repeated + "\x00!"


def test_patterns_were_collected() -> None:
    assert len(PATTERNS) > 60


@pytest.mark.parametrize("name", sorted(PATTERNS))
def test_pattern_runs_in_linear_time(name: str) -> None:
    pattern = PATTERNS[name]
    is_bytes = isinstance(pattern.pattern, bytes)
    for text in _inputs(pattern):
        subject: str | bytes = text.encode("utf-8", "surrogatepass") if is_bytes else text
        started = time.perf_counter()
        pattern.search(subject)
        elapsed = time.perf_counter() - started
        assert elapsed < BUDGET_SECONDS, f"{name} took {elapsed:.2f}s on {text[:30]!r}"


def test_detection_of_a_maximal_request_is_fast() -> None:
    filler = "%27%20or%20" * 3000
    view = RequestView(
        method="POST",
        target="/"
        + "../" * 1000
        + "?"
        + "&".join(f"p{i}=${{jndi:{filler[:200]}" for i in range(500)),
        path="/" + "../" * 1000,
        query="&".join(f"p{i}={filler[:400]}" for i in range(500)),
        headers=tuple((f"X-H{i}", "${${lower:j}ndi:" * 100) for i in range(100)),
        body=("a=" + "<script " * 16_000).encode(),
        content_type="application/x-www-form-urlencoded",
    )
    started = time.perf_counter()
    findings = detect(view)
    elapsed = time.perf_counter() - started
    assert elapsed < 5.0
    assert len(findings) <= detection.MAX_FINDINGS
