"""Extract IPs, domains, URLs, e-mail addresses and hashes from an alert."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .alert import Alert

# Scopes. Only PUBLIC indicators are ever sent to an enrichment service.
PUBLIC = "public"
INTERNAL = "internal"
RESERVED = "reserved"

RESERVED_TLDS = {"example", "test", "invalid", "localhost", "onion", "arpa"}
INTERNAL_TLDS = {"local", "lan", "internal", "corp", "intranet", "home", "localdomain"}
RESERVED_DOMAINS = ("example.com", "example.net", "example.org")

# Generic TLDs accepted in free text, next to every two-letter country code. A domain with any
# other TLD is still picked up from a URL, an e-mail address or a field that holds host names.
COMMON_TLDS = set(
    "com net org info biz edu gov mil int io app dev xyz online site top club shop store live "
    "click link work icu vip cloud tech space website fun host press win bid loan men date "
    "stream download racing review trade party science cyou sbs cfd rest quest monster buzz "
    "pro name mobi asia agency digital email network services solutions support systems today "
    "world zone page web blog news media finance bank".split()
)
# Two-letter TLDs that are far more often file extensions in logs.
FILE_LIKE = {"py", "sh", "pl", "rs", "so", "md", "ps", "cc", "vb", "db", "js", "gz"}

DOMAIN_FIELD = re.compile(
    r"(^|[._])(domain|dns|query|queryname|fqdn|url|uri|site|hostname|destinationhostname)s?$", re.I
)

_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?"
URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>`|\\^{}]+", re.I)
EMAIL_RE = re.compile(
    rf"(?<![\w.+-])[\w.+-]{{1,64}}@((?:{_LABEL}\.)+[a-z][a-z0-9-]{{1,62}})\b", re.I
)
DOMAIN_RE = re.compile(
    rf"(?<![\w.@%-])((?:{_LABEL}\.)+(?:xn--[a-z0-9-]{{2,59}}|[a-z]{{2,63}}))(?![\w@-]|\.\w)", re.I
)
IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
IPV6_RE = re.compile(
    r"(?<![\w:.])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?:(?<=:)(?:\d{1,3}\.){3}\d{1,3})?(?![\w:])",
    re.I,
)
HASH_RE = re.compile(r"(?<![0-9a-z])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-z])", re.I)
IMPHASH_RE = re.compile(r"\bimphash\s*[=:]\s*[0-9a-f]{32}\b", re.I)
HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}
HASH_SKIP_FIELD = re.compile(r"(imphash|guid|logonid|session|trace|correlation)", re.I)

POWERSHELL_RE = re.compile(r"powershell|pwsh", re.I)
ENCODED_ARG_RE = re.compile(r"\s[-/\u2013]e(?:c|n[a-z]*)?\s+[\"']?([A-Za-z0-9+/]{16,}={0,2})", re.I)


@dataclass
class IOC:
    type: str  # ip, domain, url, email, md5, sha1, sha256
    value: str
    scope: str
    fields: list[str] = field(default_factory=list)


def refang(text: str) -> str:
    """Undo the usual defanging: hxxp://, [.], (.), [:], [at]."""
    text = re.sub(r"\bh(?:xx|\*\*)p(s?)(?=\[?:)", r"http\1", text, flags=re.I)
    text = re.sub(r"\[:(//)?\]", lambda m: ":" + (m.group(1) or ""), text)
    text = re.sub(r"\[(?:\.|dot)\]|\((?:\.|dot)\)|\{\.\}", ".", text, flags=re.I)
    return re.sub(r"\[(?:@|at)\]", "@", text, flags=re.I)


def defang(value: str) -> str:
    """Make an indicator safe to paste into a ticket or chat."""
    value = re.sub(r"^http", "hxxp", value, flags=re.I)
    return value.replace("://", "[://]").replace(".", "[.]").replace("@", "[@]")


def ip_scope(value: str) -> str:
    ip = ipaddress.ip_address(value)
    if any(ip in net for net in _INTERNAL_NETS if net.version == ip.version):
        return INTERNAL
    return PUBLIC if ip.is_global and not ip.is_multicast else RESERVED


_INTERNAL_NETS = [
    ipaddress.ip_network(net)
    for net in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "127.0.0.0/8",
        "fc00::/7",
        "fe80::/10",
        "::1/128",
    )
]


def domain_scope(value: str, internal_domains: tuple[str, ...] = ()) -> str:
    if any(value == d or value.endswith("." + d) for d in internal_domains):
        return INTERNAL
    tld = value.rsplit(".", 1)[-1]
    if tld in INTERNAL_TLDS:
        return INTERNAL
    if tld in RESERVED_TLDS or any(value == d or value.endswith("." + d) for d in RESERVED_DOMAINS):
        return RESERVED
    return PUBLIC


def _known_tld(tld: str) -> bool:
    if tld in RESERVED_TLDS or tld in INTERNAL_TLDS or tld in COMMON_TLDS:
        return True
    return tld.startswith("xn--") or (len(tld) == 2 and tld not in FILE_LIKE)


def _valid_ip(value: str) -> str | None:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    # Windows logs IPv4 clients as ::ffff:192.0.2.1.
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def decode_powershell(text: str) -> list[str]:
    """Decode the argument of `powershell -EncodedCommand`. Nothing is executed."""
    decoded = []
    start = POWERSHELL_RE.search(text)
    if not start:
        return decoded
    for match in ENCODED_ARG_RE.finditer(text, start.end()):
        blob = match.group(1)
        try:
            script = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True).decode(
                "utf-16-le"
            )
        except (binascii.Error, UnicodeDecodeError):
            continue
        if script and sum(ch.isprintable() or ch in "\r\n\t" for ch in script) / len(script) > 0.95:
            decoded.append(script)
    return decoded


def _scan(text: str, field_name: str):
    """Yield (type, value) pairs found in one field value."""
    text = refang(text)
    domain_field = bool(DOMAIN_FIELD.search(field_name))

    for match in URL_RE.finditer(text):
        url = match.group().rstrip(".,;:!?)]")
        try:
            host = (urlsplit(url).hostname or "").rstrip(".")
        except ValueError:
            continue
        ip = _valid_ip(host)
        if ip:
            yield "ip", ip
        elif re.fullmatch(rf"(?:{_LABEL}\.)+[a-z][a-z0-9-]{{1,62}}", host, re.I):
            yield "domain", host.lower()
        else:
            continue
        yield "url", re.sub(r"(?<=://)[^/?#]*@", "", url)  # drop user:password@
    # What a URL path contains (file names, version numbers) is not an indicator by itself.
    text = URL_RE.sub(" ", text)

    for match in EMAIL_RE.finditer(text):
        yield "email", match.group().lower()
        yield "domain", match.group(1).lower()
    text = EMAIL_RE.sub(" ", text)

    for match in IPV4_RE.finditer(text):
        if ip := _valid_ip(match.group()):
            yield "ip", ip
    for match in IPV6_RE.finditer(text):
        ip = _valid_ip(match.group())
        if ip and ip != "::":
            yield "ip", ip

    if not HASH_SKIP_FIELD.search(field_name):
        for match in HASH_RE.finditer(IMPHASH_RE.sub(" ", text)):
            value = match.group().lower()
            if len(set(value)) > 4:  # skip padding such as 0000...
                yield HASH_TYPES[len(value)], value

    for match in DOMAIN_RE.finditer(text):
        value = match.group(1).lower()
        if domain_field or _known_tld(value.rsplit(".", 1)[-1]):
            yield "domain", value


def extract(alert: Alert, internal_domains: tuple[str, ...] = ()) -> tuple[list[IOC], list[str]]:
    """Return the indicators and any decoded PowerShell scripts."""
    internal = tuple(d.lower().strip(".") for d in internal_domains)
    found: dict[tuple[str, str], IOC] = {}
    scripts: dict[str, None] = {}

    def add(text: str, field_name: str) -> None:
        for kind, value in _scan(text, field_name):
            ioc = found.get((kind, value))
            if ioc is None:
                ioc = found[(kind, value)] = IOC(kind, value, _scope(kind, value, internal))
            if field_name not in ioc.fields:
                ioc.fields.append(field_name)

    for event in alert.events:
        for name, value in event.fields.items():
            add(value, name)
            for script in decode_powershell(value):
                scripts[script] = None
                add(script, f"{name} (decoded)")

    order = ("ip", "domain", "url", "email", "sha256", "sha1", "md5")
    return sorted(found.values(), key=lambda i: order.index(i.type)), list(scripts)


def _scope(kind: str, value: str, internal: tuple[str, ...]) -> str:
    if kind == "ip":
        return ip_scope(value)
    if kind == "domain":
        return domain_scope(value, internal)
    if kind == "email":
        return domain_scope(value.rsplit("@", 1)[1], internal)
    if kind == "url":
        host = urlsplit(value).hostname or ""
        return ip_scope(host) if _valid_ip(host) else domain_scope(host.rstrip("."), internal)
    return PUBLIC
