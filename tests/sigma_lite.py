"""A small Sigma matcher, just enough to run the rules in this repository against test logs.

It is a test helper, not a Sigma engine: use pySigma or sigma-cli to convert rules for a SIEM.
Anything it does not know raises an error, so an unsupported rule can never pass by accident.
"""

import re
from fnmatch import fnmatchcase

TOKEN = re.compile(r"\(|\)|\b(?:all|1) of [\w*]+|\band\b|\bor\b|\bnot\b|\w+")


def _compare(actual, expected, modifiers):
    text, wanted = str(actual), str(expected)
    if modifiers == ["re"]:
        return re.search(wanted, text) is not None
    text, wanted = text.lower(), wanted.lower()
    if modifiers == ["contains"]:
        return wanted in text
    if modifiers == ["startswith"]:
        return text.startswith(wanted)
    if modifiers == ["endswith"]:
        return text.endswith(wanted)
    if not modifiers:
        return text == wanted
    raise ValueError(f"unsupported modifiers: {modifiers}")


def _selection(selection, event):
    if not isinstance(selection, dict):
        raise ValueError("only field selections are supported")
    for key, expected in selection.items():
        name, *modifiers = key.split("|")
        values = expected if isinstance(expected, list) else [expected]
        if any(
            not isinstance(v, (str, int)) or "re" not in modifiers and "*" in str(v) for v in values
        ):
            raise ValueError("wildcards and special values are not supported")
        if name not in event or not any(_compare(event[name], v, modifiers) for v in values):
            return False
    return True


def matches(rule, event):
    detection = rule["detection"]
    results = {k: _selection(v, event) for k, v in detection.items() if k != "condition"}
    condition = detection["condition"]
    if TOKEN.sub("", condition).strip():
        raise ValueError(f"unsupported condition: {condition}")
    tokens = TOKEN.findall(condition)

    def atom():
        token = tokens.pop(0)
        if token == "not":
            return not atom()
        if token == "(":
            value = either()
            if tokens.pop(0) != ")":
                raise ValueError("missing )")
            return value
        if " of " in token:
            amount, _, pattern = token.partition(" of ")
            chosen = [v for k, v in results.items() if fnmatchcase(k, pattern)]
            if not chosen:
                raise ValueError(f"nothing is called {pattern}")
            return all(chosen) if amount == "all" else any(chosen)
        return results[token]

    def both():
        value = atom()
        while tokens and tokens[0] == "and":
            tokens.pop(0)
            value = atom() and value
        return value

    def either():
        value = both()
        while tokens and tokens[0] == "or":
            tokens.pop(0)
            value = both() or value
        return value

    value = either()
    if tokens:
        raise ValueError(f"unsupported condition: {condition}")
    return value
