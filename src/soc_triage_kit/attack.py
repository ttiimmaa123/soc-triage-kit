"""Map an alert to MITRE ATT&CK techniques with small, readable rules."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import cache
from importlib.resources import files

from .alert import Alert, Event
from .iocs import refang

MAX_FIELD = 20_000  # characters of one field value that the rules look at


@dataclass
class Match:
    rule_id: str
    technique: str
    name: str
    tactics: list[str]
    level: str
    why: dict[str, str]
    evidence: str


@cache
def ruleset() -> dict:
    path = files("soc_triage_kit") / "data" / "attack_rules.json"
    return json.loads(path.read_text(encoding="utf-8"))


def _condition(event: Event, condition: dict) -> str | None:
    """The matched text, or None."""
    pattern = condition["regex"]
    name = condition["field"]
    values = event.fields.values() if name == "*" else [event.get(name)]
    for value in values:
        value = value[:MAX_FIELD]
        found = re.search(pattern, value, re.I)
        if found:
            # Start at the beginning of the word, so that "invoice.zip" is shown and not ".zip".
            start = found.start()
            before = value[max(0, start - 60) : start]
            start -= len(before) - len(re.sub(r"\S+$", "", before))
            return " ".join(value[start : start + 160].split())
    return None


def _match(rule: dict, events: list[Event]) -> str | None:
    total, evidence = 0, None
    for event in events:
        hits = [_condition(event, condition) for condition in rule["all"]]
        if all(hit is not None for hit in hits):
            total += event.count
            evidence = evidence or hits[-1]
    return evidence if total >= rule.get("min_count", 1) else None


def _make(rule_id: str, technique: str, level: str, why: dict, evidence: str) -> Match:
    info = ruleset()["techniques"][technique]
    return Match(rule_id, technique, info["name"], info["tactics"], level, why, evidence)


FAILED = re.compile(r"Failed password for|authentication failure", re.I)
ACCEPTED = re.compile(r"Accepted (password|publickey|keyboard-interactive)", re.I)
SSH_SOURCE = re.compile(r"\bfrom (\S+) port \d+|\brhost=(\S+)")


def _logon(event: Event) -> tuple[str, str] | None:
    """(source address, "failed" | "success") for a Windows or SSH logon event."""
    event_id, message = event.get("event_id"), event.get("message")
    if event_id in ("4625", "4771", "4776") or FAILED.search(message):
        outcome = "failed"
    elif event_id == "4624" or ACCEPTED.search(message):
        outcome = "success"
    else:
        return None
    source = event.get("src")
    if not source or source == "-":
        found = SSH_SOURCE.search(message)
        source = (found.group(1) or found.group(2)) if found else ""
    source = refang(source).lower().removeprefix("::ffff:")
    return (source, outcome) if source and source != "-" else None


def success_after_failures(alert: Alert, minimum: int = 5) -> Match | None:
    """A successful logon that follows at least `minimum` failures from the same address.

    Order matters and exports are often newest first, so events without a readable time
    are left out instead of being guessed at.
    """
    timed = [(event.time, event) for event in alert.events if event.time and _logon(event)]
    failures: dict[str, int] = {}
    # On equal timestamps the success is handled first, so that a tie never counts as "after".
    timed.sort(key=lambda item: (item[0], _logon(item[1])[1] == "failed"))
    for _, event in timed:
        source, outcome = _logon(event)
        if outcome == "failed":
            failures[source] = failures.get(source, 0) + event.count
        elif failures.get(source, 0) >= minimum:
            count, user = failures[source], event.get("user")
            return _make(
                "success-after-failures",
                "T1078",
                "high",
                {
                    "en": f"A successful logon came after {count} failures from the same address",
                    "ru": f"После неудачных входов ({count}) с того же адреса был успешный вход",
                },
                f"{source} -> {user}" if user else source,
            )
    return None


def map_attack(alert: Alert, scripts: list[str] | None = None) -> list[Match]:
    """All matches, one per technique, strongest first.

    `scripts` are decoded PowerShell scripts. They are checked like command lines.
    """
    events = alert.events + [Event({"CommandLine": script}) for script in scripts or []]
    matches: dict[str, Match] = {}
    follow_up = success_after_failures(alert)
    if follow_up:
        matches[follow_up.technique] = follow_up
    for rule in ruleset()["rules"]:
        evidence = _match(rule, events)
        if evidence is not None and rule["technique"] not in matches:
            matches[rule["technique"]] = _make(
                rule["id"], rule["technique"], rule["level"], rule["why"], evidence
            )
    return sorted(matches.values(), key=lambda m: ("high", "medium", "low").index(m.level))
