import json
from datetime import datetime, timezone

import pytest

from soc_triage_kit.alert import AlertError, load_alert, parse_alert, parse_time


def test_splunk_ndjson_export():
    lines = [{"preview": False, "result": {"src": "192.0.2.1", "EventCode": "4625"}}] * 2
    alert = parse_alert("\n".join(map(json.dumps, lines)))
    assert len(alert.events) == 2
    assert alert.events[0].get("event_id") == "4625"


def test_nested_fields_and_lists():
    alert = parse_alert('{"rule": {"name": "X"}, "winlog": {"event_id": 1}, "ips": ["a", null, 3]}')
    assert alert.name == "X"
    assert alert.events[0].get("event_id") == "1"
    assert alert.events[0].fields["ips"] == "a\n\n3"


def test_elasticsearch_hits():
    text = '{"hits": {"total": 1, "hits": [{"_id": "1", "_source": {"host": {"name": "h1"}}}]}}'
    assert parse_alert(text).values("host") == ["h1"]


def test_shared_fields_are_kept_with_embedded_events():
    text = '{"rule_name": "R", "events": [{"user": "a"}, {"user": "b"}]}'
    alert = parse_alert(text)
    assert alert.name == "R"
    assert alert.values("user") == ["a", "b"]


def test_csv_and_plain_text():
    assert parse_alert("src,count\n192.0.2.1,37\n", suffix=".csv").events[0].count == 37
    assert len(parse_alert("one\n\ntwo\n", suffix=".log").events) == 2


@pytest.mark.parametrize("text", ["", "  \n", "[]"])
def test_empty_input(text):
    with pytest.raises(AlertError):
        parse_alert(text, suffix=".json")


def test_broken_json_is_an_error_and_not_plain_text():
    with pytest.raises(AlertError):
        parse_alert('{"a": 1', suffix=".json")


def test_deeply_nested_json_is_an_error():
    with pytest.raises(AlertError):
        parse_alert("[" * 200_000, suffix=".json")


def test_file_with_a_byte_order_mark(tmp_path):
    path = tmp_path / "a.json"
    path.write_text('{"user": "a"}', encoding="utf-8-sig")
    assert load_alert(path).values("user") == ["a"]


@pytest.mark.parametrize(
    "value",
    [
        "2026-01-15T09:41:07Z",
        "2026-01-15T14:41:07+0500",
        "2026-01-15 09:41:07",
        "2026-01-15T09:41:07.0000000Z",
        "1768470067",
        "1768470067000",
    ],
)
def test_time_formats(value):
    assert parse_time(value) == datetime(2026, 1, 15, 9, 41, 7, tzinfo=timezone.utc)


def test_unreadable_time():
    assert parse_time("yesterday") is None
