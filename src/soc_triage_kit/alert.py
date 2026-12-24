"""Load an exported alert (JSON, NDJSON, CSV or plain text) into flat events."""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

MAX_BYTES = 20 * 1024 * 1024

# Different products name the same thing differently. The first alias that has a value wins.
# Matching ignores case.
ALIASES: dict[str, tuple[str, ...]] = {
    "time": ("_time", "@timestamp", "timestamp", "TimeCreated", "EventTime", "time"),
    "rule": ("rule_name", "search_name", "rule_title", "rule.name", "alert_name", "signature"),
    "event_id": ("EventCode", "EventID", "event_id", "winlog.event_id", "event.code"),
    "src": (
        "src_ip",
        "src",
        "source.ip",
        "SourceIp",
        "IpAddress",
        "Source_Network_Address",
        "client_ip",
        "clientip",
    ),
    "dest": ("dest_ip", "dest", "destination.ip", "DestinationIp", "dst_ip", "dst"),
    "user": (
        "user",
        "user.name",
        "TargetUserName",
        "Account_Name",
        "username",
        "recipient",
    ),
    "host": ("host.name", "ComputerName", "Computer", "hostname", "dest_host", "host"),
    "command": (
        "CommandLine",
        "process.command_line",
        "Process_Command_Line",
        "command_line",
        "process",
    ),
    "action": ("action", "event.outcome", "outcome", "status"),
    "count": ("count", "failure_count", "event_count"),
    "message": ("message", "_raw", "raw", "body", "description"),
}


class AlertError(ValueError):
    """The file could not be read as an alert."""


@dataclass
class Event:
    """One log line or result row, with nested keys joined by dots."""

    fields: dict[str, str]

    def __post_init__(self) -> None:
        self._lower = {key.lower(): value for key, value in reversed(self.fields.items())}

    def get(self, name: str) -> str:
        """Value of a normalised name from ALIASES, or of a raw field name."""
        for alias in ALIASES.get(name, (name,)):
            value = self._lower.get(alias.lower(), "")
            if value:
                return value
        return ""

    @property
    def time(self) -> datetime | None:
        return parse_time(self.get("time"))

    @property
    def count(self) -> int:
        """How many raw events this row stands for (`stats count` rows carry a count)."""
        value = self.get("count")
        return max(1, int(value)) if re.fullmatch(r"\d{1,9}", value) else 1


@dataclass
class Alert:
    source: str
    events: list[Event] = field(default_factory=list)

    @property
    def name(self) -> str:
        return next((e.get("rule") for e in self.events if e.get("rule")), "")

    def values(self, name: str) -> list[str]:
        """Distinct values of a normalised field, in order of appearance."""
        return list(dict.fromkeys(v for e in self.events if (v := e.get(name)) and v != "-"))


def parse_time(value: str) -> datetime | None:
    """ISO 8601 or Unix epoch. Times without a zone are taken as UTC."""
    value = value.strip()
    if not value:
        return None
    try:
        if re.fullmatch(r"\d{10}(\.\d+)?", value):
            return datetime.fromtimestamp(float(value), timezone.utc)
        if re.fullmatch(r"\d{13}", value):
            return datetime.fromtimestamp(int(value) / 1000, timezone.utc)
        text = re.sub(r"[Zz]$", "+00:00", value)
        text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)
        # Python 3.10 accepts only 3 or 6 fractional digits.
        text = re.sub(r"\.(\d+)", lambda m: "." + m.group(1)[:6].ljust(6, "0"), text)
        parsed = datetime.fromisoformat(text)
    except (ValueError, OverflowError, OSError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def flatten(value: object, prefix: str = "") -> dict[str, str]:
    """{"a": {"b": 1}} -> {"a.b": "1"}. Lists of scalars become one multi-line value."""
    if isinstance(value, dict):
        out: dict[str, str] = {}
        for key, item in value.items():
            out.update(flatten(item, f"{prefix}.{key}" if prefix else str(key)))
        return out
    if isinstance(value, list):
        if any(isinstance(item, (dict, list)) for item in value):
            out = {}
            for index, item in enumerate(value):
                out.update(flatten(item, f"{prefix}.{index}" if prefix else str(index)))
            return out
        return {prefix: "\n".join("" if item is None else str(item) for item in value)}
    return {prefix: "" if value is None else str(value)}


def _rows(data: object) -> list[object]:
    """Unwrap the containers that exports usually come in."""
    if isinstance(data, list):
        return [row for item in data for row in _rows(item)]
    if isinstance(data, dict):
        if isinstance(data.get("result"), dict):  # Splunk: {"preview": false, "result": {...}}
            return [data["result"]]
        for key in ("results", "events"):
            if isinstance(data.get(key), list) and data[key]:
                shared = {k: v for k, v in data.items() if k != key and not isinstance(v, list)}
                return [{**shared, **row} if isinstance(row, dict) else row for row in data[key]]
        hits = data.get("hits")
        if isinstance(hits, dict) and isinstance(hits.get("hits"), list):  # Elasticsearch
            return [hit.get("_source", hit) for hit in hits["hits"] if isinstance(hit, dict)]
    return [data]


def _parse_json(text: str) -> list[object] | None:
    try:
        return _rows(json.loads(text))
    except json.JSONDecodeError:
        pass
    rows: list[object] = []
    for line in filter(str.strip, text.splitlines()):
        try:
            rows.extend(_rows(json.loads(line)))
        except json.JSONDecodeError:
            return None
    return rows


def parse_alert(text: str, source: str = "alert", suffix: str = "") -> Alert:
    text = text.lstrip("\ufeff")
    if not text.strip():
        raise AlertError("the file is empty")

    rows: list[object] | None = None
    try:
        if suffix == ".csv":
            rows = [
                {k: v for k, v in row.items() if k is not None}
                for row in csv.DictReader(io.StringIO(text))
            ]
        elif text.lstrip()[0] in "{[":
            rows = _parse_json(text)
            if rows is None and suffix in (".json", ".ndjson", ".jsonl"):
                raise AlertError("the file is not valid JSON or NDJSON")
        elif suffix in (".json", ".ndjson", ".jsonl"):
            raise AlertError("the file is not valid JSON or NDJSON")
    except (csv.Error, RecursionError) as error:
        raise AlertError(f"the file could not be parsed: {error or 'nested too deeply'}") from error
    if rows is None:  # plain text: one event per line
        rows = [{"message": line} for line in text.splitlines() if line.strip()]

    events = [Event(flatten(r) if isinstance(r, dict) else {"message": str(r)}) for r in rows]
    if not events:
        raise AlertError("the file has no events")
    return Alert(source=source, events=events)


def load_alert(path: Path) -> Alert:
    if path.stat().st_size > MAX_BYTES:
        raise AlertError(f"the file is larger than {MAX_BYTES // 1024 // 1024} MB")
    text = path.read_text(encoding="utf-8", errors="replace")
    return parse_alert(text, source=path.name, suffix=path.suffix.lower())
