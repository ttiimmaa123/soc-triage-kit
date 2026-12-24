"""Optional reputation lookups in VirusTotal and AbuseIPDB.

Nothing here runs unless the user asks for it. Only public IPs, public domains and file hashes
are sent. URLs, e-mail addresses, internal names and private addresses never leave the machine.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass

from .iocs import IOC, PUBLIC

VT_URL = "https://www.virustotal.com/api/v3"
ABUSE_URL = "https://api.abuseipdb.com/api/v2/check"
VT_PATHS = {
    "ip": "ip_addresses",
    "domain": "domains",
    "md5": "files",
    "sha1": "files",
    "sha256": "files",
}
HASHES = ("sha256", "sha1", "md5")

MALICIOUS, SUSPICIOUS, CLEAN, UNKNOWN, ERROR = (
    "malicious",
    "suspicious",
    "clean",
    "unknown",
    "error",
)


@dataclass
class Result:
    ioc: str
    provider: str
    verdict: str
    detail: str


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the API key header to another host."""

    def redirect_request(self, *args, **kwargs):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def http_get(url: str, headers: dict[str, str], timeout: float = 20) -> tuple[int, dict]:
    """Return (status, JSON body). Raises OSError when there is no usable answer."""
    if not url.startswith("https://"):
        raise OSError("refusing a URL that is not https")
    request = urllib.request.Request(url, headers=headers)  # noqa: S310 - https is checked above
    try:
        with _opener.open(request, timeout=timeout) as response:
            return response.status, json.loads(response.read(5_000_000))
    except urllib.error.HTTPError as error:
        return error.code, {}
    except ValueError as error:
        raise OSError("the answer was not JSON") from error


Fetch = Callable[[str, dict[str, str]], tuple[int, dict]]


class _Stop(Exception):
    """The provider will refuse every further request (bad key or used-up quota)."""


def _check_status(status: int) -> str | None:
    if status in (401, 403):
        raise _Stop(f"the API key was refused (HTTP {status})")
    if status == 429:
        raise _Stop("the request quota is used up (HTTP 429)")
    return None if status == 200 else f"HTTP {status}"


def virustotal(ioc: IOC, key: str, fetch: Fetch = http_get) -> Result:
    url = f"{VT_URL}/{VT_PATHS[ioc.type]}/{urllib.parse.quote(ioc.value, safe='')}"
    status, body = fetch(url, {"x-apikey": key, "Accept": "application/json"})
    if status == 404:
        return Result(ioc.value, "VirusTotal", UNKNOWN, "not in VirusTotal")
    if problem := _check_status(status):
        return Result(ioc.value, "VirusTotal", ERROR, problem)
    stats = body["data"]["attributes"]["last_analysis_stats"]
    bad, odd = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
    total = sum(int(stats.get(k, 0)) for k in ("malicious", "suspicious", "harmless", "undetected"))
    verdict = MALICIOUS if bad >= 3 else SUSPICIOUS if bad + odd else CLEAN if total else UNKNOWN
    return Result(ioc.value, "VirusTotal", verdict, f"{bad} malicious, {odd} suspicious of {total}")


def abuseipdb(ioc: IOC, key: str, fetch: Fetch = http_get) -> Result:
    query = urllib.parse.urlencode({"ipAddress": ioc.value, "maxAgeInDays": 90})
    status, body = fetch(f"{ABUSE_URL}?{query}", {"Key": key, "Accept": "application/json"})
    if problem := _check_status(status):
        return Result(ioc.value, "AbuseIPDB", ERROR, problem)
    data = body["data"]
    score, reports = int(data["abuseConfidenceScore"]), int(data.get("totalReports") or 0)
    if data.get("isWhitelisted"):
        verdict = CLEAN
    else:
        verdict = (
            MALICIOUS
            if score >= 75
            else SUSPICIOUS
            if score >= 25
            else CLEAN
            if reports
            else UNKNOWN
        )
    return Result(
        ioc.value, "AbuseIPDB", verdict, f"score {score}/100, {reports} reports in 90 days"
    )


def lookup_plan(iocs: list[IOC], limit: int) -> tuple[list[IOC], int]:
    """What may be looked up, and how many indicators the limit left out.

    An alert usually lists several hashes of the same file, so only the strongest type found in
    each set of fields is used.
    """
    best: dict[tuple[str, ...], str] = {}
    for ioc in iocs:
        if ioc.type in HASHES:
            fields = tuple(ioc.fields)
            if fields not in best or HASHES.index(ioc.type) < HASHES.index(best[fields]):
                best[fields] = ioc.type
    allowed = [
        ioc
        for ioc in iocs
        if ioc.scope == PUBLIC
        and ioc.type in VT_PATHS
        and (ioc.type not in HASHES or best[tuple(ioc.fields)] == ioc.type)
    ]
    # Hashes first: they are few and say the most, and the limit should not cut them.
    allowed.sort(key=lambda ioc: ioc.type not in HASHES)
    return allowed[:limit], max(0, len(allowed) - limit)


def enrich(
    iocs: list[IOC],
    vt_key: str = "",
    abuse_key: str = "",
    vt_delay: float = 15.0,
    fetch: Fetch = http_get,
    sleep: Callable[[float], None] = time.sleep,
) -> list[Result]:
    """Look up every given indicator. One failed lookup never stops the rest."""
    results: list[Result] = []
    providers = [
        ("VirusTotal", vt_key, virustotal, vt_delay, iocs),
        ("AbuseIPDB", abuse_key, abuseipdb, 0.0, [i for i in iocs if i.type == "ip"]),
    ]
    for provider, key, check, delay, targets in providers:
        if not key:
            continue
        for number, ioc in enumerate(targets):
            if number and delay:
                sleep(delay)
            try:
                results.append(check(ioc, key, fetch))
            except _Stop as stop:
                skipped = len(targets) - number
                results.append(Result("*", provider, ERROR, f"{stop}, {skipped} not checked"))
                break
            except (OSError, KeyError, TypeError, ValueError) as error:
                kind = "no answer" if isinstance(error, OSError) else "unexpected answer"
                results.append(Result(ioc.value, provider, ERROR, kind))
    return results
