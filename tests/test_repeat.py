"""Tests for rule evaluation and repeated trials. No Docker or network needed."""

from datetime import UTC, datetime, timedelta

import pytest

from benchmark.repeat import (
    NO_LOG,
    NO_MATCH,
    RULES,
    TOO_LATE,
    Attack,
    check_logging,
    evaluate,
    run_trial,
    start_time_from,
    summarise,
    to_markdown,
)
from benchmark.sigma_eval import SigmaRule, UnsupportedRule
from benchmark.variants import SCENARIOS

START = datetime(2026, 12, 20, 10, 0, 20, tzinfo=UTC)
CRON = SCENARIOS["T1053.003"]
RULE = SigmaRule.load(RULES / CRON.rule)


def line(message, after):
    return {"message": message, "@timestamp": (START + timedelta(seconds=after)).isoformat()}


CONTROL = line("Dec 20 10:01:01 h CRON[9]: (root) CMD (/bin/true okc)", 41)
ATTACK = line("Dec 20 10:01:01 h CRON[8]: (root) CMD (/tmp/bma.sh)", 41)
TRUSTED = line("Dec 20 10:01:01 h CRON[8]: (root) CMD (/usr/local/bin/bma)", 41)
RELOAD = line("Dec 20 10:01:01 h cron[1]: (*system*) RELOAD (/etc/crontab)", 40)
MISSED = {"15": False, "30": False, "45": False, "65": False}


def trial(docs, number=1):
    results, unexplained = evaluate(
        number, CRON, RULE, docs, [Attack("crontab_tmp", "bma", START)], "okc"
    )
    return results[0], unexplained


def test_late_evidence_depends_on_the_window():
    result, _ = trial([RELOAD, CONTROL, ATTACK])
    assert result.caught == {"15": False, "30": False, "45": True, "65": True}
    assert result.latency_seconds == 41 and result.reason == ""


def test_line_after_the_longest_window_is_a_miss():
    result, _ = trial([CONTROL, line(ATTACK["message"], 68)])
    assert result.caught == MISSED and result.reason == TOO_LATE


def test_reload_line_alone_is_not_a_detection():
    result, _ = trial([RELOAD, CONTROL])
    assert result.caught == MISSED and result.reason == NO_LOG


def test_logged_but_unmatched_is_a_rule_gap():
    result, _ = trial([CONTROL, TRUSTED])
    assert result.caught == MISSED and result.reason == NO_MATCH
    assert "/usr/local/bin" in result.evidence


def test_unexplained_match_is_counted_once_and_not_credited():
    other = line("Dec 20 10:01:01 h CRON[7]: (root) CMD (/tmp/someone.sh)", 41)
    result, unexplained = trial([CONTROL, other, other])
    assert result.caught["65"] is False and unexplained == 1


@pytest.mark.parametrize("docs", [None, [], [ATTACK]])
def test_broken_logging_is_not_evaluated(docs):
    assert trial(docs)[0].status == "NOT EVALUATED"


def test_failed_attack_is_not_evaluated():
    results, _ = evaluate(
        1, CRON, RULE, [CONTROL], [Attack("crontab_tmp", "bma", None, "boom")], "okc"
    )
    assert results[0].status == "NOT EVALUATED" and "boom" in results[0].reason


def test_summary_leaves_out_unevaluated_trials():
    results = [trial([CONTROL, ATTACK])[0], trial(None, 2)[0]]
    rows = summarise(CRON, results)
    assert rows[0]["evaluated"] == 1 and rows[0]["caught_by_window"]["65"] == 1
    report = to_markdown("T1053.003", CRON, RULE, 2, rows, 0)
    assert "| crontab_tmp | 0/1 | 0/1 | 1/1 | 1/1 |" in report


@pytest.mark.parametrize("technique", sorted(SCENARIOS))
def test_every_trial_cleans_up_every_variant(technique, monkeypatch):
    monkeypatch.setattr("benchmark.repeat.time.sleep", lambda _: None)
    scenario = SCENARIOS[technique]
    commands = []

    def run(command):
        commands.append(command)
        assert "{" not in command
        return True, "START=1.5\n", ""

    class Collector:
        def collect_logs(self, window, log_types):
            raise RuntimeError("query broke")

    with pytest.raises(RuntimeError):
        run_trial(1, scenario, SigmaRule.load(RULES / scenario.rule), run, Collector())
    assert len(commands) == 2 * len(scenario.variants) + 2


def test_account_rule():
    rule = SigmaRule.load(RULES / SCENARIOS["T1136.001"].rule)
    assert rule.matches({"message": "h useradd[12]: new user: name=bma, UID=999"})
    assert not rule.matches({"message": "h userdel[12]: delete user 'bma'"})


def test_report_says_why_trials_were_not_evaluated():
    rows = summarise(CRON, [trial(None)[0]])
    assert "NOT EVALUATED: Elasticsearch query failed (1)" in to_markdown(
        "T1053.003", CRON, RULE, 1, rows, 0
    )


@pytest.mark.parametrize("arrives", [True, False])
def test_logging_check_stops_the_run_when_logs_do_not_arrive(arrives, monkeypatch):
    clock = iter(range(0, 1000, 30))
    monkeypatch.setattr("benchmark.repeat.time.sleep", lambda _: None)
    monkeypatch.setattr("benchmark.repeat.time.monotonic", lambda: next(clock))
    sent = []

    class Collector:
        def collect_logs(self, window, log_types):
            return [{"message": sent[0]}] if arrives else []

    def run(command):
        sent.append(command)
        return True, "START=1.5\n", ""

    if arrives:
        check_logging(CRON, run, Collector())
    else:
        with pytest.raises(SystemExit, match="No trials were run"):
            check_logging(CRON, run, Collector())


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
