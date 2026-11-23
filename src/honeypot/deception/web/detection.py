"""Rule-based classification of web requests.

Detection never executes or evaluates a payload. Each request is split into
segments (raw target, normalized path, each query and form parameter, each header
and cookie, and the raw body) and every rule is matched against the segment
locations it applies to. A match produces a :class:`Finding` that records the rule,
its confidence and the matching excerpt, so every classification is explainable.

All patterns use bounded repetition to keep matching time linear in the input size.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, Literal
from urllib.parse import unquote

from honeypot.common.text import decode_bytes, truncate

Confidence = Literal["low", "medium", "high"]

MAX_PARAMETERS = 200
MAX_FINDINGS = 25
EVIDENCE_CONTEXT = 40
EVIDENCE_LIMIT = 200


class Location(StrEnum):
    TARGET = "target"
    PATH = "path"
    QUERY = "query"
    FORM = "form"
    BODY = "body"
    HEADER = "header"


class Category(StrEnum):
    SQL_INJECTION = "sql_injection"
    CROSS_SITE_SCRIPTING = "cross_site_scripting"
    DIRECTORY_TRAVERSAL = "directory_traversal"
    LOCAL_FILE_INCLUSION = "local_file_inclusion"
    REMOTE_FILE_INCLUSION = "remote_file_inclusion"
    SERVER_SIDE_REQUEST_FORGERY = "server_side_request_forgery"
    COMMAND_INJECTION = "command_injection"
    JNDI_INJECTION = "jndi_injection"
    TEMPLATE_INJECTION = "template_injection"
    EXPRESSION_INJECTION = "expression_injection"
    XML_EXTERNAL_ENTITY = "xml_external_entity"
    DESERIALIZATION = "deserialization"
    AUTHENTICATION_BYPASS = "authentication_bypass"
    FILE_UPLOAD_ABUSE = "file_upload_abuse"


@dataclass(frozen=True)
class Segment:
    location: Location
    text: str
    name: str | None = None

    @property
    def label(self) -> str:
        return f"{self.location.value}:{self.name}" if self.name else self.location.value


@dataclass(frozen=True)
class Finding:
    category: str
    rule_id: str
    description: str
    confidence: Confidence
    location: str
    evidence: str


@dataclass(frozen=True)
class Rule:
    id: str
    category: Category
    description: str
    confidence: Confidence
    pattern: re.Pattern[str]
    locations: frozenset[Location]


@dataclass(frozen=True)
class Check:
    """A detection implemented in code rather than as a single pattern."""

    id: str
    category: Category
    confidence: Confidence
    description: str

    def finding(self, location: str, evidence: str) -> Finding:
        return Finding(
            self.category.value, self.id, self.description, self.confidence, location, evidence
        )


JNDI_LOOKUP: Final = Check(
    "jndi-lookup",
    Category.JNDI_INJECTION,
    "high",
    "JNDI lookup expression (Log4Shell, CVE-2021-44228)",
)
URL_OVERRIDE_HEADER: Final = Check(
    "authbypass-url-override-header",
    Category.AUTHENTICATION_BYPASS,
    "medium",
    "URL override header used to bypass front-end access rules",
)
SPOOFED_CLIENT_IP: Final = Check(
    "authbypass-spoofed-client-ip",
    Category.AUTHENTICATION_BYPASS,
    "low",
    "Loopback address supplied in a client IP header",
)
JAVA_BINARY_OBJECT: Final = Check(
    "deser-java-binary",
    Category.DESERIALIZATION,
    "high",
    "Binary Java serialized object in the request body",
)
UPLOAD_SERVER_CONFIG: Final = Check(
    "upload-server-config",
    Category.FILE_UPLOAD_ABUSE,
    "high",
    "Upload of a web server configuration file",
)
UPLOAD_DOUBLE_EXTENSION: Final = Check(
    "upload-double-extension",
    Category.FILE_UPLOAD_ABUSE,
    "high",
    "Upload with a script extension hidden before another extension",
)
UPLOAD_EXECUTABLE_EXTENSION: Final = Check(
    "upload-executable-extension",
    Category.FILE_UPLOAD_ABUSE,
    "high",
    "Upload of a file with a server-side script or executable extension",
)
UPLOAD_SCRIPT_CONTENT: Final = Check(
    "upload-script-content",
    Category.FILE_UPLOAD_ABUSE,
    "high",
    "Uploaded content contains server-side code",
)
CHECKS: Final[tuple[Check, ...]] = (
    JNDI_LOOKUP,
    URL_OVERRIDE_HEADER,
    SPOOFED_CLIENT_IP,
    JAVA_BINARY_OBJECT,
    UPLOAD_SERVER_CONFIG,
    UPLOAD_DOUBLE_EXTENSION,
    UPLOAD_EXECUTABLE_EXTENSION,
    UPLOAD_SCRIPT_CONTENT,
)

ALL: Final = frozenset(Location) - {Location.TARGET}
PARAMETERS: Final = frozenset({Location.QUERY, Location.FORM})
NOT_RAW_BODY: Final = ALL - {Location.BODY}


def _rule(
    rule_id: str,
    category: Category,
    confidence: Confidence,
    description: str,
    pattern: str,
    locations: frozenset[Location] = ALL,
) -> Rule:
    return Rule(
        rule_id,
        category,
        description,
        confidence,
        re.compile(pattern, re.IGNORECASE),
        locations,
    )


_COMMANDS = (
    r"(?:wget|curl|nc|ncat|netcat|bash|sh|zsh|ksh|chmod|tftp|busybox|python[23]?|perl|php|"
    r"ruby|rm|cat|id|uname|whoami|ping|nslookup|echo|telnet|powershell|cmd(?:\.exe)?)"
)
_LOCAL_HOST = (
    r"(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|0x7f[0-9a-f]{0,6}|2130706433|"
    r"\[::(?:1|ffff:127\.0\.0\.1)?\]|10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|"
    r"172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})"
)
_SQL_GAP = r"(?:\s|/\*[^*]{0,40}\*/|\(){1,10}"

RULES: Final[tuple[Rule, ...]] = (
    # SQL injection
    _rule(
        "sqli-union-select",
        Category.SQL_INJECTION,
        "high",
        "UNION SELECT query fragment",
        rf"\bunion{_SQL_GAP}(?:(?:all|distinct){_SQL_GAP})?select\b",
    ),
    _rule(
        "sqli-quoted-tautology",
        Category.SQL_INJECTION,
        "high",
        "Quote-terminated boolean tautology such as ' OR '1'='1",
        r"['\"`]\s{0,10}\)?\s{0,10}(?:(?:or|and|xor)\b|\|\||&&)\s{0,10}\(?\s{0,10}['\"`]?"
        r"(\w{1,20})['\"`]?\s{0,10}(?:=|like\b)\s{0,10}['\"`]?\1\b",
    ),
    _rule(
        "sqli-numeric-tautology",
        Category.SQL_INJECTION,
        "medium",
        "Numeric boolean tautology such as OR 1=1",
        r"\b(?:or|and)\s{1,10}(\d{1,10})\s{0,10}=\s{0,10}\1\b",
        NOT_RAW_BODY,
    ),
    _rule(
        "sqli-comment-terminator",
        Category.SQL_INJECTION,
        "low",
        "Quote followed by an SQL comment sequence",
        r"['\"`]\s{0,10}\)?\s{0,10}(?:--(?:[\s-]|$)|#|/\*)",
        NOT_RAW_BODY,
    ),
    _rule(
        "sqli-time-delay",
        Category.SQL_INJECTION,
        "high",
        "Time-delay function used for blind SQL injection",
        r"\b(?:sleep|pg_sleep)\s{0,10}\(\s{0,10}\d{1,5}(?:\.\d{1,5})?\s{0,10}\)"
        r"|\bbenchmark\s{0,10}\(\s{0,10}\d{3,12}\s{0,10},"
        r"|\bwaitfor\s{1,10}delay\s{1,10}['\"]\d"
        r"|\bdbms_pipe\.receive_message\s{0,10}\(",
    ),
    _rule(
        "sqli-schema-probe",
        Category.SQL_INJECTION,
        "medium",
        "Reference to database metadata tables or variables",
        r"\binformation_schema\b|\bmysql\.user\b|\bsys(?:objects|columns|users)\b"
        r"|\bpg_(?:catalog|shadow|user)\b|\bsqlite_master\b|@@(?:version|datadir|hostname)\b",
    ),
    _rule(
        "sqli-stacked-query",
        Category.SQL_INJECTION,
        "medium",
        "Stacked SQL statement after a terminated value",
        r"['\"\d)]\s{0,10};\s{0,10}(?:(?:drop|truncate|alter|create)\s{1,10}"
        r"(?:table|database|schema|user|procedure)\b|(?:exec(?:ute)?|declare|shutdown)\b"
        r"|insert\s{1,10}into\b|delete\s{1,10}from\b|update\s{1,10}\w{1,64}\s{1,10}set\b)",
    ),
    _rule(
        "sqli-error-based",
        Category.SQL_INJECTION,
        "medium",
        "Function commonly used for error-based SQL injection",
        r"\b(?:extractvalue|updatexml)\s{0,10}\(|\bconvert\s{0,10}\(\s{0,10}int\s{0,10},"
        r"|\bcast\s{0,10}\([^)]{0,100}?\bas\s{1,10}(?:int|integer|numeric|signed)\b"
        r"|\bexp\s{0,10}\(\s{0,10}~",
    ),
    _rule(
        "sqli-file-or-command",
        Category.SQL_INJECTION,
        "high",
        "SQL construct that reads files, writes files or runs commands",
        r"\bxp_cmdshell\b|\bload_file\s{0,10}\(|\binto\s{1,10}(?:out|dump)file\b",
    ),
    # Cross-site scripting
    _rule(
        "xss-script-tag",
        Category.CROSS_SITE_SCRIPTING,
        "high",
        "Script element",
        r"<\s{0,10}/?\s{0,10}script\b",
    ),
    _rule(
        "xss-event-handler",
        Category.CROSS_SITE_SCRIPTING,
        "medium",
        "HTML element with an inline event handler",
        r"<[a-z][a-z0-9-]{0,20}\b[^>]{0,256}?[\s/\"']on[a-z]{3,20}\s{0,10}=",
    ),
    _rule(
        "xss-script-uri",
        Category.CROSS_SITE_SCRIPTING,
        "medium",
        "Script URI scheme",
        r"(?:^|[\s\"'=(])(?:javascript|vbscript|livescript)\s{0,10}:",
    ),
    _rule(
        "xss-embedded-content",
        Category.CROSS_SITE_SCRIPTING,
        "medium",
        "Element that embeds active content",
        r"<\s{0,10}(?:iframe|frameset|object|embed|applet)\b",
    ),
    _rule(
        "xss-script-sink",
        Category.CROSS_SITE_SCRIPTING,
        "low",
        "JavaScript function or property typical of XSS proofs of concept",
        r"\balert\s{0,10}[(`]|\bprompt\s{0,10}\(|\bdocument\.cookie\b|\bstring\.fromcharcode\s{0,10}\(",
    ),
    # Directory traversal and file inclusion
    _rule(
        "traversal-dot-segment",
        Category.DIRECTORY_TRAVERSAL,
        "medium",
        "Parent directory reference",
        r"\.\.[/\\]|[/\\]\.\.$",
    ),
    _rule(
        "traversal-encoded",
        Category.DIRECTORY_TRAVERSAL,
        "high",
        "Encoded or overlong-encoded parent directory reference",
        r"%2e%2e(?:%2f|%5c|/|\\)|\.\.(?:%2f|%5c)|%252e%252e|%c0%ae|%c0%af|%c1%9c|%e0%80%af",
        frozenset({Location.TARGET}),
    ),
    _rule(
        "lfi-unix-file",
        Category.LOCAL_FILE_INCLUSION,
        "high",
        "Reference to a sensitive Unix system file",
        r"(?<![a-z0-9_.-])(?:etc/(?:passwd|shadow|group|hosts|issue|crontab|sudoers)\b"
        r"|proc/self/(?:environ|cmdline|maps|status|fd)\b|proc/version\b"
        r"|var/log/(?:apache2?|httpd|nginx)/)",
    ),
    _rule(
        "lfi-windows-file",
        Category.LOCAL_FILE_INCLUSION,
        "high",
        "Reference to a sensitive Windows system file",
        r"\bwindows[/\\](?:win\.ini|system\.ini|system32[/\\](?:drivers[/\\]etc[/\\]hosts"
        r"|config[/\\]sam|cmd\.exe))|\bboot\.ini\b|\binetpub[/\\]wwwroot\b",
    ),
    _rule(
        "lfi-stream-wrapper",
        Category.LOCAL_FILE_INCLUSION,
        "high",
        "PHP stream wrapper or file URI",
        r"\b(?:php|phar|zip|expect|glob|compress\.zlib|data)://|\bfile://",
    ),
    _rule(
        "rfi-remote-script",
        Category.REMOTE_FILE_INCLUSION,
        "medium",
        "Parameter set to a remote URL shaped like a file inclusion payload",
        r"^[^=]{0,128}=\s{0,10}(?:https?|ftps?)://[^\s?#]{1,2048}"
        r"(?:\.txt(?:\?[^\s]{0,64})?|\?)$",
        PARAMETERS,
    ),
    # Server-side request forgery
    _rule(
        "ssrf-cloud-metadata",
        Category.SERVER_SIDE_REQUEST_FORGERY,
        "high",
        "Cloud instance metadata address or path",
        r"\b169\.254\.169\.254\b|\bmetadata\.google\.internal\b|\b100\.100\.100\.200\b"
        r"|\bfd00:ec2::254\b|/latest/(?:meta-data|user-data|api/token)\b"
        r"|/computemetadata/v1\b|/metadata/(?:instance|identity)\b",
    ),
    _rule(
        "ssrf-internal-url",
        Category.SERVER_SIDE_REQUEST_FORGERY,
        "medium",
        "Parameter set to a URL on a loopback or private address",
        rf"^[^=]{{0,128}}=\s{{0,10}}(?:https?|gopher|dict|ftp|ldap|tftp)://{_LOCAL_HOST}"
        r"(?:[:/?#]|$)",
        PARAMETERS,
    ),
    _rule(
        "ssrf-uncommon-scheme",
        Category.SERVER_SIDE_REQUEST_FORGERY,
        "medium",
        "URL scheme commonly abused for request forgery",
        r"\b(?:gopher|dict|tftp)://",
    ),
    # Command injection
    _rule(
        "cmdi-chained-command",
        Category.COMMAND_INJECTION,
        "medium",
        "Shell command chained after a metacharacter",
        rf"(?:;|\|\|?|&&|&\s|`|\$\()\s{{0,10}}(?:/(?:usr/)?(?:local/)?s?bin/)?{_COMMANDS}\b",
    ),
    _rule(
        "cmdi-download-execute",
        Category.COMMAND_INJECTION,
        "high",
        "Download-and-execute or reverse shell command",
        r"\b(?:wget|curl)\s{1,10}[^\n]{0,200}?(?:https?|ftp)://"
        r"|\bchmod\s{1,10}(?:\+x|[0-7]{3,4}|[ugoa]{1,4}\+[rwx]{1,3})\b"
        r"|/bin/(?:ba)?sh\b|\bbusybox\s{1,10}[a-z]|/dev/(?:tcp|udp)/"
        r"|\b(?:nc|ncat|netcat)\s{1,10}(?:-[a-z]{1,5}\s{1,10}){0,6}-e\b",
    ),
    _rule(
        "cmdi-shellshock",
        Category.COMMAND_INJECTION,
        "high",
        "Shellshock function definition (CVE-2014-6271)",
        r"\(\)\s{0,10}\{\s{0,10}:?\s{0,10};\s{0,10}\}\s{0,10};|\(\)\s{0,10}\{\s{0,10}_\s{0,10};"
        r"\s{0,10}\}\s{0,10}>_\[",
    ),
    # Template and expression language injection
    _rule(
        "ssti-arithmetic-probe",
        Category.TEMPLATE_INJECTION,
        "medium",
        "Template expression probe such as {{7*7}}",
        r"\{\{\s{0,10}\d{1,6}\s{0,10}[*+]\s{0,10}\d{1,6}\s{0,10}\}\}"
        r"|\$\{\s{0,10}\d{1,6}\s{0,10}[*+]\s{0,10}\d{1,6}\s{0,10}\}"
        r"|#\{\s{0,10}\d{1,6}\s{0,10}[*+]\s{0,10}\d{1,6}\s{0,10}\}"
        r"|<%=\s{0,10}\d{1,6}\s{0,10}[*+]\s{0,10}\d{1,6}\s{0,10}%>",
    ),
    _rule(
        "ssti-object-traversal",
        Category.TEMPLATE_INJECTION,
        "high",
        "Template expression walking Python object internals",
        r"\{[{%][^}]{0,200}?(?:__class__|__mro__|__subclasses__|__globals__|__builtins__"
        r"|__import__|config\.items|request\.application|lipsum\.__|cycler\.__|joiner\.__)",
    ),
    _rule(
        "expression-ognl",
        Category.EXPRESSION_INJECTION,
        "high",
        "OGNL expression of the kind used against Apache Struts",
        r"%\{\s{0,10}\(?\s{0,10}#|\$\{\s{0,10}\(\s{0,10}#|#_memberaccess"
        r"|@java\.lang\.runtime@|\bognl(?:context|util)\b",
    ),
    _rule(
        "expression-spring",
        Category.EXPRESSION_INJECTION,
        "high",
        "Spring expression or class loader manipulation",
        r"\bt\s{0,10}\(\s{0,10}java\.lang\.(?:runtime|processbuilder|system)\s{0,10}\)"
        r"|\bclass\.module\.classloader\b|\bclass\.classloader\b",
    ),
    _rule(
        "xxe-external-entity",
        Category.XML_EXTERNAL_ENTITY,
        "high",
        "XML entity declaration referring to an external resource",
        r"<!entity\s[^>]{0,500}?\b(?:system|public)\b",
    ),
    # Deserialization
    _rule(
        "deser-java-object",
        Category.DESERIALIZATION,
        "high",
        "Base64-encoded Java serialized object",
        r"\brO0AB[A-Za-z0-9+/]{8}",
    ),
    _rule(
        "deser-php-object",
        Category.DESERIALIZATION,
        "high",
        "PHP serialized object",
        r"\b[OC]:\+?\d{1,4}:\"[a-z_\\][\w\\]{0,200}\":\d{1,4}:\{",
    ),
    _rule(
        "deser-dotnet-gadget",
        Category.DESERIALIZATION,
        "high",
        ".NET serialized payload or known gadget type",
        r"\bAAEAAAD/////|\"\$type\"\s{0,10}:\s{0,10}\"[^\"]{0,200}?(?:ObjectDataProvider"
        r"|WindowsIdentity|ActivitySurrogateSelector|TypeConfuseDelegate|AssemblyInstaller)"
        r"|<ObjectDataProvider\b",
    ),
    _rule(
        "deser-yaml-tag",
        Category.DESERIALIZATION,
        "high",
        "YAML tag that instantiates arbitrary objects",
        r"!!python/(?:object|name|module)|!!javax\.script\.scriptenginemanager"
        r"|!!java\.net\.urlclassloader",
    ),
    # Authentication bypass
    _rule(
        "authbypass-path-parameter",
        Category.AUTHENTICATION_BYPASS,
        "medium",
        "Path parameter trick used to bypass access rules",
        r"\.\.;|/;[a-z0-9]{0,10}/|/\.;/",
        frozenset({Location.TARGET}),
    ),
)

_JNDI = re.compile(r"\$\{\s{0,10}jndi\s{0,10}:", re.IGNORECASE)
_LOOKUP_OBFUSCATION = re.compile(
    r"\$\{(?:(?:lower|upper):([^${}]{0,50})|::-([^${}]{0,50})"
    r"|[a-z0-9]{0,20}:[^${}]{0,100}?:-([^${}]{0,50}))\}",
    re.IGNORECASE,
)
_OVERRIDE_HEADERS: Final = frozenset({"x-original-url", "x-rewrite-url", "x-override-url"})
_CLIENT_IP_HEADERS: Final = frozenset(
    {
        "x-forwarded-for",
        "x-real-ip",
        "x-client-ip",
        "x-remote-ip",
        "x-remote-addr",
        "x-originating-ip",
        "true-client-ip",
        "client-ip",
    }
)
_LOOPBACK_VALUE = re.compile(r"^\s{0,10}(?:127\.0\.0\.1|localhost|::1|0\.0\.0\.0)\b", re.IGNORECASE)
_JAVA_SERIALIZED_MAGIC = b"\xac\xed\x00\x05"


@dataclass(frozen=True)
class EnumerationRule:
    id: str
    category: str
    description: str
    pattern: re.Pattern[str]


@dataclass(frozen=True)
class EnumerationFinding:
    category: str
    rule_id: str
    description: str
    resource: str


def _enumeration(rule_id: str, category: str, description: str, pattern: str) -> EnumerationRule:
    return EnumerationRule(rule_id, category, description, re.compile(pattern, re.IGNORECASE))


ENUMERATION_RULES: Final[tuple[EnumerationRule, ...]] = (
    _enumeration(
        "enum-secrets-file",
        "sensitive_file",
        "Request for a file that commonly holds credentials or secrets",
        r"(?:^|/)(?:\.env(?:\.[a-z0-9_-]{1,20})?|\.aws/credentials|\.npmrc|\.pypirc|\.netrc"
        r"|\.htpasswd|\.git-credentials|\.docker/config\.json|id_(?:rsa|dsa|ecdsa|ed25519)"
        r"(?:\.pub)?|wp-config\.php(?:\.(?:bak|old|save|orig|txt|swp)|~)"
        r"|config\.php\.(?:bak|old)|credentials\.json|secrets?\.(?:json|ya?ml))$",
    ),
    _enumeration(
        "enum-source-control",
        "source_control",
        "Request for version control metadata",
        r"(?:^|/)\.(?:git|svn|hg|bzr)(?:/|$)|(?:^|/)\.ds_store$",
    ),
    _enumeration(
        "enum-backup-file",
        "backup_file",
        "Request for a backup, dump or archive file",
        r"\.(?:sql|bak|backup|old|orig|swp|tar|tgz|tar\.gz|zip|rar|7z)$",
    ),
    _enumeration(
        "enum-diagnostics",
        "diagnostic_endpoint",
        "Request for a diagnostic or debugging endpoint",
        r"(?:^|/)(?:phpinfo|info|test|i)\.php$|^/server-(?:status|info)(?:/|$)"
        r"|^/actuator(?:/|$)|^/debug/(?:pprof|vars)(?:/|$)|^/_profiler(?:/|$)"
        r"|^/telescope(?:/|$)|^/(?:elmah|trace)\.axd$",
    ),
    _enumeration(
        "enum-admin-interface",
        "admin_interface",
        "Request for a common administration interface",
        r"^/(?:phpmyadmin|pma|myadmin|mysqladmin|adminer(?:\.php)?|manager/html|host-manager"
        r"|admin(?:istrator)?|cpanel|webadmin|solr/admin|jmx-console|web-console|console"
        r"|jenkins|wp-admin)(?:/|$)",
    ),
    _enumeration(
        "enum-vulnerable-endpoint",
        "vulnerable_endpoint",
        "Request for an endpoint associated with publicly known vulnerabilities",
        r"/vendor/phpunit/[^?]{0,200}?eval-stdin\.php$|^/cgi-bin/|^/boaform/|^/hnap1(?:/|$)"
        r"|^/gponform/|^/setup\.cgi$|^/goform/|^/remote/fgt_lang$|^/dana-na/"
        r"|^/global-protect/|^/mgmt/tm/|^/owa/auth/|^/ecp/|^/autodiscover/autodiscover\.xml$"
        r"|\.action$",
    ),
)

_TOOLS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = tuple(
    (name, re.compile(pattern, re.IGNORECASE))
    for name, pattern in (
        ("sqlmap", r"sqlmap"),
        ("nikto", r"nikto"),
        ("nmap", r"\bnmap\b"),
        ("masscan", r"masscan"),
        ("zgrab", r"zgrab"),
        ("nuclei", r"nuclei"),
        ("gobuster", r"gobuster"),
        ("dirbuster", r"dirbuster"),
        ("ffuf", r"fuzz faster u fool|\bffuf\b"),
        ("wfuzz", r"wfuzz"),
        ("wpscan", r"wpscan"),
        ("whatweb", r"whatweb"),
        ("acunetix", r"acunetix"),
        ("nessus", r"nessus"),
        ("openvas", r"openvas"),
        ("hydra", r"\bhydra\b"),
        ("censys", r"censysinspect"),
        ("curl", r"^curl/"),
        ("wget", r"^wget/"),
        ("python-requests", r"python-requests"),
        ("python-urllib", r"python-urllib"),
        ("go-http-client", r"go-http-client"),
        ("libwww-perl", r"libwww-perl"),
    )
)


@dataclass(frozen=True)
class RequestView:
    """The parts of an HTTP request that detection looks at."""

    method: str
    target: str
    path: str
    query: str
    headers: tuple[tuple[str, str], ...]
    body: bytes
    content_type: str
    form_fields: tuple[tuple[str, str], ...] = ()


def decode_component(text: str, *, plus_as_space: bool = False, rounds: int = 3) -> str:
    """Percent-decode repeatedly so that double-encoded payloads are exposed."""
    if plus_as_space:
        text = text.replace("+", " ")
    for _ in range(rounds):
        decoded = unquote(text, errors="replace")
        if decoded == text:
            break
        text = decoded
    return text


def split_parameters(text: str, *, separator: str = "&") -> list[str]:
    return [part for part in text.split(separator, MAX_PARAMETERS)[:MAX_PARAMETERS] if part]


def build_segments(view: RequestView) -> list[Segment]:
    segments = [
        Segment(Location.TARGET, view.target),
        Segment(Location.PATH, decode_component(view.path)),
    ]
    segments.extend(
        Segment(Location.QUERY, decode_component(part, plus_as_space=True))
        for part in split_parameters(view.query)
    )
    if view.content_type == "application/x-www-form-urlencoded":
        body_text = decode_bytes(view.body)
        segments.extend(
            Segment(Location.FORM, decode_component(part, plus_as_space=True))
            for part in split_parameters(body_text)
        )
    elif view.form_fields:
        segments.extend(
            Segment(Location.FORM, f"{name}={value}") for name, value in view.form_fields
        )
    elif view.body:
        segments.append(Segment(Location.BODY, decode_bytes(view.body)))
    for name, value in view.headers:
        if name.lower() == "cookie":
            segments.extend(
                Segment(Location.HEADER, decode_component(part.strip()), name)
                for part in split_parameters(value, separator=";")
            )
        else:
            segments.append(Segment(Location.HEADER, decode_component(value), name))
    return segments


def _excerpt(text: str, start: int, end: int) -> str:
    begin = max(0, start - EVIDENCE_CONTEXT)
    finish = min(len(text), end + EVIDENCE_CONTEXT)
    return truncate(text[begin:finish], EVIDENCE_LIMIT)


def _deobfuscate_lookups(text: str) -> str:
    """Collapse Log4j lookup obfuscation such as ``${lower:j}`` or ``${::-n}``."""
    for _ in range(10):
        collapsed = _LOOKUP_OBFUSCATION.sub(
            lambda match: next(group for group in match.groups() if group is not None), text
        )
        if collapsed == text:
            break
        text = collapsed
    return text


def detect(view: RequestView) -> list[Finding]:
    """Return the findings for a request, at most one per rule and location."""
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    def add(finding: Finding) -> None:
        key = (finding.rule_id, finding.location)
        if key in seen or len(findings) >= MAX_FINDINGS:
            return
        seen.add(key)
        findings.append(finding)

    for segment in build_segments(view):
        for rule in RULES:
            if segment.location not in rule.locations:
                continue
            match = rule.pattern.search(segment.text)
            if match:
                add(
                    Finding(
                        rule.category.value,
                        rule.id,
                        rule.description,
                        rule.confidence,
                        segment.label,
                        _excerpt(segment.text, match.start(), match.end()),
                    )
                )
        if "${" in segment.text:
            normalized = _deobfuscate_lookups(segment.text)
            match = _JNDI.search(normalized)
            if match:
                excerpt = _excerpt(normalized, match.start(), match.end())
                add(JNDI_LOOKUP.finding(segment.label, excerpt))
        if segment.location is Location.HEADER and segment.name is not None:
            header = segment.name.lower()
            evidence = truncate(segment.text, EVIDENCE_LIMIT)
            if header in _OVERRIDE_HEADERS:
                add(URL_OVERRIDE_HEADER.finding(segment.label, evidence))
            elif header in _CLIENT_IP_HEADERS and _LOOPBACK_VALUE.match(segment.text):
                add(SPOOFED_CLIENT_IP.finding(segment.label, evidence))
    if _JAVA_SERIALIZED_MAGIC in view.body:
        add(JAVA_BINARY_OBJECT.finding(Location.BODY.value, "aced0005"))
    return findings


def detect_enumeration(path: str) -> list[EnumerationFinding]:
    decoded = decode_component(path)
    return [
        EnumerationFinding(rule.category, rule.id, rule.description, truncate(decoded, 512))
        for rule in ENUMERATION_RULES
        if rule.pattern.search(decoded)
    ]


def identify_tools(user_agent: str | None) -> list[str]:
    """Return ``tool:<name>`` tags for well-known clients and scanners."""
    if not user_agent:
        return ["user-agent:missing"]
    return [f"tool:{name}" for name, pattern in _TOOLS if pattern.search(user_agent)]


_SCRIPT_CONTENT = re.compile(rb"<\?php|<\?=|<%@|<%=|<jsp:|#!/bin/(?:ba)?sh", re.IGNORECASE)
_EXECUTABLE_EXTENSION = re.compile(
    r"\.(?:php\d?|phtml|phar|pht|phps|jspx?|aspx?|ashx|asmx|cer|cgi|pl|py|sh|exe|dll|war|jar)$",
    re.IGNORECASE,
)
_DOUBLE_EXTENSION = re.compile(
    r"\.(?:php\d?|phtml|phar|jspx?|aspx?)\.[a-z0-9]{1,5}$", re.IGNORECASE
)
_SERVER_CONFIG_FILES: Final = frozenset({".htaccess", "web.config", ".user.ini"})


def classify_upload(filename: str | None, content: bytes, location: str) -> list[Finding]:
    """Classify an uploaded file by its name and leading content."""
    findings: list[Finding] = []
    if filename:
        basename = filename.replace("\\", "/").rsplit("/", 1)[-1]
        evidence = truncate(basename, EVIDENCE_LIMIT)
        if basename.lower() in _SERVER_CONFIG_FILES:
            findings.append(UPLOAD_SERVER_CONFIG.finding(location, evidence))
        elif _DOUBLE_EXTENSION.search(basename):
            findings.append(UPLOAD_DOUBLE_EXTENSION.finding(location, evidence))
        elif _EXECUTABLE_EXTENSION.search(basename):
            findings.append(UPLOAD_EXECUTABLE_EXTENSION.finding(location, evidence))
    match = _SCRIPT_CONTENT.search(content, 0, 65_536)
    if match:
        begin = max(0, match.start() - EVIDENCE_CONTEXT)
        excerpt = decode_bytes(content[begin : match.end() + EVIDENCE_CONTEXT])
        findings.append(UPLOAD_SCRIPT_CONTENT.finding(location, truncate(excerpt, EVIDENCE_LIMIT)))
    return findings


def iter_rules() -> Iterator[tuple[str, str, str]]:
    """Yield ``(rule_id, category, description)`` for documentation and tests."""
    for rule in RULES:
        yield rule.id, rule.category.value, rule.description
    for check in CHECKS:
        yield check.id, check.category.value, check.description
    for enumeration in ENUMERATION_RULES:
        yield enumeration.id, enumeration.category, enumeration.description
