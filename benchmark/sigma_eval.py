"""Run a small, strict subset of Sigma against log documents.

Supports: field selections, lists (OR), the modifiers contains, startswith,
endswith and all, and conditions built from and / or / not / parentheses.
Anything else raises UnsupportedRule, so a rule is never silently skipped.
"""

import re
from pathlib import Path
from typing import Any

import yaml


class UnsupportedRule(ValueError):
    """The rule uses a Sigma feature this evaluator does not implement."""


OPS = {
    "equals": lambda value, want: value == want,
    "contains": lambda value, want: want in value,
    "startswith": lambda value, want: value.startswith(want),
    "endswith": lambda value, want: value.endswith(want),
}


def _field_matches(doc: dict[str, Any], key: str, expected: Any) -> bool:
    field, *modifiers = key.split("|")
    need_all = "all" in modifiers
    kinds = [m for m in modifiers if m != "all"] or ["equals"]
    if len(kinds) != 1 or kinds[0] not in OPS:
        raise UnsupportedRule(f"modifier not supported: {key}")
    if field not in doc or doc[field] is None:
        return False
    value = str(doc[field]).lower()  # Sigma string matching ignores case
    wanted = expected if isinstance(expected, list) else [expected]
    for item in wanted:
        if item is None or "*" in str(item) or "?" in str(item):
            raise UnsupportedRule(f"null and wildcard values not supported: {key}")
    hits = [OPS[kinds[0]](value, str(item).lower()) for item in wanted]
    return all(hits) if need_all else any(hits)


class SigmaRule:
    def __init__(self, data: dict[str, Any]):
        self.title = data["title"]
        detection = dict(data["detection"])
        self.condition = detection.pop("condition")
        self.selections = detection
        if not isinstance(self.condition, str):
            raise UnsupportedRule("condition must be one string")
        self.tokens = re.findall(r"\(|\)|[^\s()]+", self.condition)
        for name, selection in self.selections.items():
            if not isinstance(selection, dict):
                raise UnsupportedRule(f"selection '{name}' must be a mapping")
        self.matches({})  # fail now, not in the middle of a benchmark
        for selection in self.selections.values():
            for key, expected in selection.items():
                _field_matches({key.split("|")[0]: ""}, key, expected)

    @classmethod
    def load(cls, path: str | Path) -> "SigmaRule":
        with open(path) as handle:
            return cls(yaml.safe_load(handle))

    def matches(self, doc: dict[str, Any]) -> bool:
        results = {
            name: all(_field_matches(doc, key, want) for key, want in selection.items())
            for name, selection in self.selections.items()
        }
        tokens = list(self.tokens)

        def either() -> bool:
            value = both()
            while tokens and tokens[0] == "or":
                tokens.pop(0)
                value = both() or value
            return value

        def both() -> bool:
            value = single()
            while tokens and tokens[0] == "and":
                tokens.pop(0)
                value = single() and value
            return value

        def single() -> bool:
            if not tokens:
                raise UnsupportedRule(f"bad condition: {self.condition}")
            token = tokens.pop(0)
            if token == "not":
                return not single()
            if token == "(":
                value = either()
                if not tokens or tokens.pop(0) != ")":
                    raise UnsupportedRule(f"bad condition: {self.condition}")
                return value
            if token not in results:
                raise UnsupportedRule(f"unknown word in condition: {token}")
            return results[token]

        value = either()
        if tokens:
            raise UnsupportedRule(f"bad condition: {self.condition}")
        return value
