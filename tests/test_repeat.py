"""Tests for rule evaluation and repeated trials. No Docker or network needed."""

from datetime import UTC, datetime, timedelta

import pytest

from benchmark.repeat import RULES, SCENARIOS, evaluate, start_time_from, summarise
from benchmark.sigma_eval import SigmaRule, UnsupportedRule

START = datetime(2026, 12, 20, 10, 0, 20, tzinfo=UTC)
CRON = SCENARIOS["T1053.003"]
RULE = SigmaRule.load(RULES / CRON.rule)


def line(message, after):
    return {"message": message, "@timestamp": (START + timedelta(seconds=after)).isoformat()}


CONTROL = line("Dec 20 10:01:01 h CRON[9]: (root) CMD (/bin/true okc)", 41)
ATTACK = line("Dec 20 10:01:01 h CRON[8]: (root) CMD (/tmp/bma.sh)", 41)
RELOAD = line("Dec 20 10:01:01 h cron[1]: (*system*) RELOAD (/etc/crontab)", 40)


def trial(docs, number=1):
    return evaluate(number, CRON, RULE, docs, START, "bma", "okc")


def test_late_evidence_is_missed_at_15_and_caught_at_65():
    result = trial([RELOAD, CONTROL, ATTACK])
    assert result.caught == {"15": False, "65": True}
    assert result.latency_seconds == 41


def test_line_after_the_longest_window_is_a_miss():
    late = line(ATTACK["message"], 68)
    result = trial([line(CONTROL["message"], 68), late])
    assert result.status == "EVALUATED" and result.latency_seconds == 68
    assert result.caught == {"15": False, "65": False}


def test_reload_line_alone_is_not_a_detection():
    assert trial([RELOAD, CONTROL]).caught == {"15": False, "65": False}


def test_harmless_job_does_not_fire_the_rule():
    result = trial([CONTROL])
    assert result.other_alerts == 0 and result.status == "EVALUATED"


def test_another_attack_is_not_credited_to_this_trial():
    other = line("Dec 20 10:01:01 h CRON[7]: (root) CMD (/tmp/bmother.sh)", 41)
    result = trial([CONTROL, other, other])
    assert result.caught["65"] is False and result.other_alerts == 1


@pytest.mark.parametrize("docs", [None, [], [ATTACK]])
def test_broken_logging_is_not_evaluated(docs):
    assert trial(docs).status == "NOT EVALUATED"


def test_summary_leaves_out_unevaluated_trials():
    summary = summarise("T1053.003", RULE, [trial([CONTROL, ATTACK]), trial(None, 2)])
    assert summary["trials_run"] == 2 and summary["trials_evaluated"] == 1
    assert summary["caught_by_window"] == {"15": 0, "65": 1}


def test_account_rule():
    rule = SigmaRule.load(RULES / SCENARIOS["T1136.001"].rule)
    assert rule.matches({"message": "h useradd[12]: new user: name=bma, UID=999"})
    assert not rule.matches({"message": "h userdel[12]: delete user 'bma'"})


def test_container_start_time():
    assert start_time_from("START=1.500000000\n").timestamp() == 1.5
    with pytest.raises(ValueError):
        start_time_from("")


def make(selection, condition="selection"):
    return SigmaRule({"title": "t", "detection": {"selection": selection, "condition": condition}})


def test_not_and_parentheses():
    rule = make({"message|contains": "x"}, "not (selection or selection)")
    assert rule.matches({"message": "y"}) and not rule.matches({"message": "x"})


@pytest.mark.parametrize(
    "selection,condition",
    [({"m|re": "x"}, "selection"), ({"m": "a*"}, "selection"), ({"m": "a"}, "1 of them")],
)
def test_unsupported_rules_fail_loudly(selection, condition):
    with pytest.raises(UnsupportedRule):
        make(selection, condition)
