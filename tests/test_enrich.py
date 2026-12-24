import io
import urllib.error
import urllib.request

import pytest

from soc_triage_kit import enrich as module
from soc_triage_kit.enrich import enrich, http_get, lookup_plan
from soc_triage_kit.iocs import IOC

IP = IOC("ip", "8.8.8.8", "public", ["src"])
DOMAIN = IOC("domain", "evil.com", "public", ["dns"])
SHA256 = IOC("sha256", "ab" * 32, "public", ["Hashes"])
MD5 = IOC("md5", "cd" * 16, "public", ["Hashes"])


def vt(malicious=0, suspicious=0, harmless=0, undetected=0):
    stats = dict(
        malicious=malicious, suspicious=suspicious, harmless=harmless, undetected=undetected
    )
    return {"data": {"attributes": {"last_analysis_stats": stats}}}


def abuse(score, reports=1, **extra):
    return {"data": {"abuseConfidenceScore": score, "totalReports": reports, **extra}}


def run(iocs, answer, **keys):
    calls, pauses = [], []

    def fetch(url, headers):
        calls.append((url, headers))
        if isinstance(answer, Exception):
            raise answer
        return answer

    return enrich(iocs, fetch=fetch, sleep=pauses.append, **keys), calls, pauses


@pytest.mark.parametrize(
    "stats, verdict",
    [
        (dict(malicious=3, harmless=60), "malicious"),
        (dict(malicious=1), "suspicious"),
        (dict(suspicious=1), "suspicious"),
        (dict(harmless=60), "clean"),
        ({}, "unknown"),
    ],
)
def test_virustotal_verdicts(stats, verdict):
    results, calls, _ = run([DOMAIN], (200, vt(**stats)), vt_key="k")
    assert results[0].verdict == verdict
    assert calls[0][0] == "https://www.virustotal.com/api/v3/domains/evil.com"
    assert calls[0][1]["x-apikey"] == "k"


@pytest.mark.parametrize(
    "body, verdict",
    [
        (abuse(90), "malicious"),
        (abuse(30), "suspicious"),
        (abuse(3), "clean"),
        (abuse(0, 0), "unknown"),
        (abuse(90, isWhitelisted=True), "clean"),
    ],
)
def test_abuseipdb_verdicts(body, verdict):
    results, calls, _ = run([IP, DOMAIN], (200, body), abuse_key="k")
    assert [r.verdict for r in results] == [verdict]  # the domain is not sent
    assert calls[0][0].endswith("?ipAddress=8.8.8.8&maxAgeInDays=90")
    assert calls[0][1]["Key"] == "k"


def test_unknown_hash():
    results, _, _ = run([SHA256], (404, {}), vt_key="k")
    assert results[0].verdict == "unknown"


@pytest.mark.parametrize("status", [401, 429])
def test_bad_key_or_quota_stops_the_provider(status):
    results, calls, _ = run([IP, DOMAIN], (status, {}), vt_key="k")
    assert len(calls) == 1
    assert results[0].verdict == "error" and "2 not checked" in results[0].detail


@pytest.mark.parametrize("answer", [OSError("secret-key"), (200, {}), (200, []), (500, {})])
def test_one_failure_does_not_stop_the_rest(answer):
    results, calls, _ = run([IP, DOMAIN], answer, vt_key="secret-key")
    assert len(calls) == 2
    assert all(r.verdict == "error" and "secret-key" not in r.detail for r in results)


def test_pause_between_virustotal_requests():
    _, _, pauses = run([IP, DOMAIN, SHA256], (404, {}), vt_key="k", vt_delay=15)
    assert pauses == [15, 15]


def test_only_public_indicators_are_planned():
    iocs = [
        IOC("ip", "10.0.0.1", "internal"),
        IOC("ip", "203.0.113.1", "reserved"),
        IOC("domain", "a.corp.com", "internal"),
        IOC("url", "https://evil.com/?token=1", "public"),
        IOC("email", "a@evil.com", "public"),
        IP,
    ]
    assert lookup_plan(iocs, 10) == ([IP], 0)


def test_plan_takes_one_hash_per_file_and_respects_the_limit():
    assert lookup_plan([IP, DOMAIN, SHA256, MD5], 2) == ([SHA256, IP], 1)


def test_plan_keeps_two_different_files():
    other = IOC("sha256", "ef" * 32, "public", ["Hashes"])
    assert lookup_plan([SHA256, other], 10)[0] == [SHA256, other]


def test_http_get_does_not_follow_redirects_or_plain_http():
    with pytest.raises(OSError):
        http_get("http://www.virustotal.com/", {})
    assert module._NoRedirect().redirect_request(None, None, 302, "", {}, "https://x") is None


def test_http_get_reads_json_and_status(monkeypatch):
    class Answer(io.BytesIO):
        status = 200

    monkeypatch.setattr(module._opener, "open", lambda *a, **k: Answer(b'{"a": 1}'))
    assert http_get("https://x.example", {}) == (200, {"a": 1})
    monkeypatch.setattr(module._opener, "open", lambda *a, **k: Answer(b"<html>"))
    with pytest.raises(OSError):
        http_get("https://x.example", {})

    def refuse(*args, **kwargs):
        raise urllib.error.HTTPError("https://x.example", 429, "", {}, None)

    monkeypatch.setattr(module._opener, "open", refuse)
    assert http_get("https://x.example", {}) == (429, {})
