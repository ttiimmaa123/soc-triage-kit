import json
from pathlib import Path

import pytest
import yaml
from sigma.collection import SigmaCollection
from sigma_lite import matches

from soc_triage_kit.attack import ruleset

RULES = Path(__file__).parent.parent / "rules"
PATHS = sorted(RULES.glob("*/*.yml"))


def load(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def logs(path):
    return json.loads((RULES / "testlogs" / f"{path.stem}.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("path", PATHS, ids=lambda p: p.stem)
def test_rule_is_valid_sigma(path):
    collection = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
    assert not collection.errors


@pytest.mark.parametrize("path", PATHS, ids=lambda p: p.stem)
def test_rule_matches_its_logs(path):
    rule, samples = load(path), logs(path)
    assert samples["match"] and samples["no_match"]
    for event in samples["match"]:
        assert matches(rule, event), event
    for event in samples["no_match"]:
        assert not matches(rule, event), event


def test_rules_have_unique_ids_and_logs():
    assert len({load(p)["id"] for p in PATHS}) == len(PATHS) >= 5
    assert {p.stem for p in PATHS} == {p.stem for p in (RULES / "testlogs").glob("*.json")}


def test_rule_tags_agree_with_the_attack_table():
    known = ruleset()["techniques"]
    for path in PATHS:
        tags = {t.removeprefix("attack.") for t in load(path)["tags"]}
        techniques = {t.upper() for t in tags if t[0] == "t" and t[1].isdigit()}
        tactics = {t for t in tags if t.upper() not in techniques}
        assert techniques <= known.keys()
        assert tactics == {tactic for t in techniques for tactic in known[t]["tactics"]}


def test_the_matcher_refuses_what_it_does_not_know():
    with pytest.raises(ValueError):
        matches({"detection": {"s": {"A|cidr": "10.0.0.0/8"}, "condition": "s"}}, {"A": "10.0.0.1"})
    with pytest.raises(ValueError):
        matches({"detection": {"s": {"A": "x"}, "condition": "s | count() > 5"}}, {"A": "x"})
