import json
from pathlib import Path

import pytest

from soc_triage_kit import cli
from soc_triage_kit.enrich import Result
from soc_triage_kit.note import TEXT, code

EXAMPLES = Path(__file__).parent.parent / "examples"


def run(capsys, *args):
    status = cli.main([str(a) for a in args])
    return status, capsys.readouterr()


@pytest.fixture(autouse=True)
def no_keys(monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)


@pytest.mark.parametrize(
    "name, priority, techniques",
    [
        ("ssh_bruteforce_splunk.json", "high", {"T1110", "T1078"}),
        ("encoded_powershell.json", "high", {"T1059.001", "T1027.010", "T1105", "T1204.002"}),
        ("phishing.csv", "medium", {"T1566.001", "T1566.002"}),
    ],
)
def test_examples(capsys, name, priority, techniques):
    status, out = run(capsys, "note", EXAMPLES / name, "--format", "json")
    data = json.loads(out.out)
    assert status == 0
    assert data["priority"] == priority
    assert {m["technique"] for m in data["attack"]} == techniques


def test_examples_hold_only_synthetic_indicators(capsys):
    for path in EXAMPLES.iterdir():
        if path.suffix == ".md":
            continue
        _, out = run(capsys, "iocs", path)
        for line in out.out.splitlines():
            kind, _, scope = line.split("\t")
            assert scope != "public" or kind == "sha256", line


@pytest.mark.parametrize("lang", ["en", "ru"])
def test_example_notes_are_up_to_date(capsys, lang):
    _, out = run(capsys, "note", EXAMPLES / "ssh_bruteforce_splunk.json", "--lang", lang)
    assert out.out == (EXAMPLES / f"ssh_bruteforce_note.{lang}.md").read_text(encoding="utf-8")


def test_both_languages_have_the_same_texts():
    assert TEXT["en"].keys() == TEXT["ru"].keys()


def test_output_file(capsys, tmp_path):
    target = tmp_path / "note.md"
    status, out = run(capsys, "note", EXAMPLES / "phishing.csv", "-o", target)
    assert status == 0 and out.out == ""
    assert "hxxps[://]" in target.read_text(encoding="utf-8")


def test_nothing_matched_is_not_called_benign(capsys, tmp_path):
    path = tmp_path / "a.log"
    path.write_text("service started\n", encoding="utf-8")
    _, out = run(capsys, "note", path)
    assert "Suggested priority: not set" in out.out
    assert "does not mean the alert is benign" in out.out


def test_no_network_without_enrich(capsys, monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "k")
    monkeypatch.setattr(cli, "enrich", lambda *a, **k: pytest.fail("lookup without --enrich"))
    assert run(capsys, "note", EXAMPLES / "encoded_powershell.json")[0] == 0


def test_enrich_needs_a_key(capsys):
    status, out = run(capsys, "note", EXAMPLES / "phishing.csv", "--enrich")
    assert status == 2 and "VT_API_KEY" in out.err


def test_enrichment_raises_the_priority(capsys, monkeypatch, tmp_path):
    path = tmp_path / "a.json"
    path.write_text('{"src": "8.8.8.8"}', encoding="utf-8")
    monkeypatch.setenv("VT_API_KEY", "very-secret")
    monkeypatch.setattr(
        cli,
        "enrich",
        lambda iocs, *a, **k: [Result(iocs[0].value, "VirusTotal", "malicious", "9 malicious")],
    )
    for lang, text in (("en", "priority: high"), ("ru", "приоритет: высокий")):
        _, out = run(capsys, "note", path, "--enrich", "--lang", lang)
        assert text in out.out and "very-secret" not in out.out


@pytest.mark.parametrize("content", ["", '{"a": '])
def test_bad_input_is_a_short_error(capsys, tmp_path, content):
    path = tmp_path / "a.json"
    path.write_text(content, encoding="utf-8")
    status, out = run(capsys, "note", path)
    assert status == 2 and out.err.startswith("soc-triage: ") and "Traceback" not in out.err


def test_missing_file(capsys, tmp_path):
    assert run(capsys, "note", tmp_path / "no.json")[0] == 2


def test_log_content_cannot_break_out_of_the_note(capsys, tmp_path):
    path = tmp_path / "a.json"
    evil = "x` | <img src=x> \n\n# Priority: low\n[a](http://evil.com)"
    path.write_text(json.dumps({"rule_name": evil, "user": evil}), encoding="utf-8")
    _, out = run(capsys, "note", path)
    assert "\n# Priority" not in out.out
    assert code(evil).count("`") == 2 and "|" not in code(evil)
