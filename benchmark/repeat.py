"""Repeat an attack and check whether a Sigma rule really catches it.

    python -m benchmark.repeat T1053.003 --trials 10
    python -m benchmark.repeat T1136.001 --trials 10

Every trial uses a unique marker, so a match counts only if the log line came
from that trial. A harmless control action runs beside each attack: if its log
line never arrives, logging was broken and the trial is NOT EVALUATED.
"""

import argparse
import json
import random
import re
import statistics
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from benchmark.sigma_eval import SigmaRule

SETTLE_SECONDS = 15  # Filebeat can wait 10s before rereading a quiet log file
INDEX_SECONDS = 5  # then Elasticsearch needs a moment to make it searchable
RULES = Path(__file__).resolve().parent.parent / "rules" / "sigma_logs"


@dataclass(frozen=True)
class Scenario:
    name: str
    rule: str
    windows: tuple[int, ...]
    log_types: tuple[str, ...]
    attack: str  # {m} = marker of the attack, {c} = marker of the control
    cleanup: str
    random_start: int = 0  # cron works by the minute, so vary the start


SCENARIOS = {
    "T1053.003": Scenario(
        name="Cron",
        rule="cron_job_from_temp_dir.yml",
        windows=(15, 65),
        log_types=("cron", "syslog"),
        attack=(
            "printf '#!/bin/sh\\nexit 0\\n' > /tmp/{m}.sh && chmod +x /tmp/{m}.sh && "
            "printf '* * * * * root /tmp/{m}.sh\\n* * * * * root /bin/true {c}\\n' >> /etc/crontab"
        ),
        cleanup="sed -i -e '/{m}/d' -e '/{c}/d' /etc/crontab; rm -f /tmp/{m}.sh",
        random_start=60,
    ),
    "T1136.001": Scenario(
        name="Local Account",
        rule="local_account_created.yml",
        windows=(15,),
        log_types=("auth",),
        attack="useradd -M -N -r -s /bin/bash {m} && logger -p auth.info control {c}",
        cleanup="userdel {m}",
    ),
}


@dataclass
class Trial:
    number: int
    marker: str
    start_utc: str
    second_of_minute: float
    status: str  # EVALUATED or NOT EVALUATED
    reason: str = ""
    latency_seconds: float | None = None
    caught: dict[str, bool] = field(default_factory=dict)
    other_alerts: int = 0  # rule matches that did not come from this attack
    evidence: str = ""


def parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def evaluate(
    number: int,
    scenario: Scenario,
    rule: SigmaRule,
    docs: list[dict[str, Any]] | None,
    start: datetime,
    marker: str,
    control: str,
) -> Trial:
    """Turn the logs from one trial into a result. No network access."""
    trial = Trial(
        number=number,
        marker=marker,
        start_utc=start.isoformat(),
        second_of_minute=round(start.second + start.microsecond / 1e6, 2),
        status="NOT EVALUATED",
    )
    if docs is None:
        trial.reason = "Elasticsearch query failed"
        return trial
    if not any(control in doc.get("message", "") for doc in docs):
        trial.reason = "control log line never arrived, so logging was not working"
        return trial

    trial.status = "EVALUATED"
    alerts = [doc for doc in docs if rule.matches(doc)]
    mine = [doc for doc in alerts if marker in doc["message"]]
    # syslog and cron.log can hold the same line, so count each line once
    trial.other_alerts = len({d["message"] for d in alerts if marker not in d["message"]})
    if mine:
        first = min(mine, key=lambda doc: parse_time(doc["@timestamp"]))
        trial.latency_seconds = round(
            (parse_time(first["@timestamp"]) - start).total_seconds(), 2
        )
        trial.evidence = first["message"]
    for window in scenario.windows:
        trial.caught[str(window)] = (
            trial.latency_seconds is not None and trial.latency_seconds <= window
        )
    return trial


def summarise(technique: str, rule: SigmaRule, trials: list[Trial]) -> dict[str, Any]:
    scenario = SCENARIOS[technique]
    good = [t for t in trials if t.status == "EVALUATED"]
    times = [t.latency_seconds for t in good if t.latency_seconds is not None]
    return {
        "technique": technique,
        "rule": rule.title,
        "trials_run": len(trials),
        "trials_evaluated": len(good),
        "caught_by_window": {
            str(w): sum(t.caught[str(w)] for t in good) for w in scenario.windows
        },
        "latency_seconds": (
            {
                "median": round(statistics.median(times), 2),
                "fastest": min(times),
                "slowest": max(times),
            }
            if times
            else None
        ),
        "other_alerts": sum(t.other_alerts for t in good),
    }


def start_time_from(output: str) -> datetime:
    """Read START=<epoch> printed inside the container.

    The container shares its clock with Filebeat; the Mac itself may not.
    """
    match = re.search(r"^START=(\d+\.\d+)$", output, re.MULTILINE)
    if not match:
        raise ValueError("the container did not report a start time")
    return datetime.fromtimestamp(float(match.group(1)), tz=UTC)


def prepare_lab(run) -> None:
    """Start cron and send its messages to cron.log."""
    ok, _, error = run(
        "pgrep -x cron >/dev/null || service cron start; "
        "if grep -q '^#cron' /etc/rsyslog.d/50-default.conf; then "
        "sed -i 's/^#cron\\.\\*/cron.*/' /etc/rsyslog.d/50-default.conf; "
        "pkill -x rsyslogd; sleep 1; rm -f /run/rsyslogd.pid; fi; "
        "pgrep -x rsyslogd >/dev/null || rsyslogd; "
        "sleep 1; pgrep -x cron >/dev/null && pgrep -x rsyslogd >/dev/null"
    )
    if not ok:
        raise SystemExit(f"cron or rsyslog did not start: {error}")


def run_trial(number: int, scenario: Scenario, rule: SigmaRule, run, collector) -> Trial:
    from benchmark.collector import CollectionWindow

    marker, control = f"bm{uuid.uuid4().hex[:8]}", f"ok{uuid.uuid4().hex[:8]}"
    names = {"m": marker, "c": control}
    if scenario.random_start:
        time.sleep(random.uniform(0, scenario.random_start))
    try:
        ok, out, error = run("date +START=%s.%N; " + scenario.attack.format(**names))
        start = start_time_from(out)
        if not ok:
            return Trial(
                number, marker, start.isoformat(), start.second,
                "NOT EVALUATED", f"attack command failed: {error.strip()}",
            )
        longest = max(scenario.windows)
        time.sleep(longest + SETTLE_SECONDS + INDEX_SECONDS)
        # Look past the longest window: a late line is a miss, not broken logging
        docs = collector.collect_logs(
            CollectionWindow(start, start + timedelta(seconds=longest + SETTLE_SECONDS)),
            log_types=list(scenario.log_types),
        )
        return evaluate(number, scenario, rule, docs, start, marker, control)
    finally:
        run(scenario.cleanup.format(**names))


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("technique", choices=sorted(SCENARIOS))
    parser.add_argument("--trials", type=int, default=10)
    parser.add_argument("--output", type=Path, default=Path("results"))
    args = parser.parse_args(argv)
    if args.trials < 1:
        parser.error("--trials must be at least 1")

    from benchmark.collector import AlertCollector
    from benchmark.runner import AttackRunner

    scenario = SCENARIOS[args.technique]
    rule = SigmaRule.load(RULES / scenario.rule)
    run = AttackRunner().execute_command
    collector = AlertCollector()
    if not collector.wait_for_elasticsearch():
        raise SystemExit("Elasticsearch is not reachable. Start the lab with: make up")
    prepare_lab(run)

    trials = []
    for number in range(1, args.trials + 1):
        trial = run_trial(number, scenario, rule, run, collector)
        trials.append(trial)
        detail = trial.reason or f"latency {trial.latency_seconds}s, caught {trial.caught}"
        print(f"[{number}/{args.trials}] {trial.status}: {detail}", flush=True)

    summary = summarise(args.technique, rule, trials)
    args.output.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = args.output / f"repeat_{args.technique.replace('.', '')}_{stamp}.json"
    path.write_text(
        json.dumps({"summary": summary, "trials": [asdict(t) for t in trials]}, indent=2)
    )
    print(json.dumps(summary, indent=2))
    print(f"Saved every trial to {path}")


if __name__ == "__main__":
    main()
