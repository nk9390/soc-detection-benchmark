"""Repeat many variants of an attack and check which ones a Sigma rule catches.

    python -m benchmark.repeat T1053.003 --trials 10
    python -m benchmark.repeat T1136.001 --trials 10 --rule path/to/your_rule.yml

Each trial plants every variant, each with its own marker, then scores them from
the same logs. A match counts only if the log line carries that marker. If the
harmless control action is not logged, the whole trial is NOT EVALUATED.
"""

import argparse
import json
import random
import re
import statistics
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from benchmark.sigma_eval import SigmaRule
from benchmark.variants import SCENARIOS, Scenario

SETTLE_SECONDS = 15  # Filebeat can wait 10s before rereading a quiet log file
INDEX_SECONDS = 5  # then Elasticsearch needs a moment to make it searchable
RULES = Path(__file__).resolve().parent.parent / "rules" / "sigma_logs"
NO_LOG = "no log line names this attack"
NO_MATCH = "logged, but the rule did not match"
TOO_LATE = "the rule matched after the longest window"


@dataclass
class Attack:
    """One planted variant."""

    variant: str
    marker: str
    start: datetime | None
    error: str = ""


@dataclass
class Result:
    trial: int
    variant: str
    marker: str
    start_utc: str
    status: str  # EVALUATED or NOT EVALUATED
    reason: str = ""  # why it was missed, or why it could not be evaluated
    latency_seconds: float | None = None
    caught: dict[str, bool] = field(default_factory=dict)
    evidence: str = ""


def parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def evaluate(
    number: int,
    scenario: Scenario,
    rule: SigmaRule,
    docs: list[dict[str, Any]] | None,
    attacks: list[Attack],
    control: str,
) -> tuple[list[Result], int]:
    """Score one trial from its logs. Also counts matches no attack explains."""
    logging_ok = docs is not None and any(control in d.get("message", "") for d in docs)
    results = []
    for attack in attacks:
        result = Result(
            trial=number,
            variant=attack.variant,
            marker=attack.marker,
            start_utc=attack.start.isoformat() if attack.start else "",
            status="NOT EVALUATED",
        )
        results.append(result)
        if attack.error or attack.start is None:
            result.reason = f"attack command failed: {attack.error}"
            continue
        if docs is None:
            result.reason = "Elasticsearch query failed"
            continue
        if not logging_ok:
            result.reason = "control log line never arrived, so logging was not working"
            continue

        result.status = "EVALUATED"
        logged = [d for d in docs if attack.marker in d.get("message", "")]
        matched = [d for d in logged if rule.matches(d)]
        if matched:
            first = min(matched, key=lambda d: parse_time(d["@timestamp"]))
            delay = parse_time(first["@timestamp"]) - attack.start
            result.latency_seconds = round(delay.total_seconds(), 2)
            result.evidence = first["message"]
            if result.latency_seconds > max(scenario.windows):
                result.reason = TOO_LATE
        elif logged:
            result.reason, result.evidence = NO_MATCH, logged[0]["message"]
        else:
            result.reason = NO_LOG
        for window in scenario.windows:
            result.caught[str(window)] = (
                result.latency_seconds is not None and result.latency_seconds <= window
            )

    if not logging_ok:
        return results, 0
    markers = [a.marker for a in attacks]
    # syslog and cron.log can hold the same line, so count each line once
    unexplained = {
        d["message"]
        for d in docs
        if rule.matches(d) and not any(m in d["message"] for m in markers)
    }
    return results, len(unexplained)


def summarise(scenario: Scenario, results: list[Result]) -> list[dict[str, Any]]:
    rows = []
    for variant in scenario.variants:
        good = [r for r in results if r.variant == variant.name and r.status == "EVALUATED"]
        times = [r.latency_seconds for r in good if r.latency_seconds is not None]
        misses = [r.reason for r in good if r.reason]
        skipped = [
            r.reason for r in results
            if r.variant == variant.name and r.status != "EVALUATED"
        ]
        rows.append(
            {
                "variant": variant.name,
                "idea": variant.idea,
                "evaluated": len(good),
                "caught_by_window": {
                    str(w): sum(r.caught[str(w)] for r in good) for w in scenario.windows
                },
                "median_latency": round(statistics.median(times), 2) if times else None,
                "fastest": min(times, default=None),
                "slowest": max(times, default=None),
                "miss_reasons": {reason: misses.count(reason) for reason in sorted(set(misses))},
                "not_evaluated_reasons": {r: skipped.count(r) for r in sorted(set(skipped))},
            }
        )
    return rows


def to_markdown(
    technique: str, scenario: Scenario, rule: SigmaRule, trials: int,
    rows: list[dict[str, Any]], unexplained: int,
) -> str:
    windows = [str(w) for w in scenario.windows]
    lines = [
        f"# {technique} ({scenario.name}): {trials} trials",
        "",
        f"Rule: {rule.title}",
        "",
        "| Variant | " + " | ".join(f"Caught by {w}s" for w in windows)
        + " | Median (range) | Why missed |",
        "|---" * (len(windows) + 3) + "|",
    ]
    for row in rows:
        caught = [f"{row['caught_by_window'][w]}/{row['evaluated']}" for w in windows]
        timing = "-"
        if row["median_latency"] is not None:
            timing = f"{row['median_latency']}s ({row['fastest']} to {row['slowest']})"
        notes = [f"{k} ({v})" for k, v in row["miss_reasons"].items()]
        notes += [
            f"NOT EVALUATED: {k} ({v})" for k, v in row["not_evaluated_reasons"].items()
        ]
        why = "; ".join(notes) or "-"
        lines.append(f"| {row['variant']} | {' | '.join(caught)} | {timing} | {why} |")
    lines += ["", f"Rule matches not explained by any planted attack: {unexplained}", ""]
    return "\n".join(lines)


def start_time_from(output: str) -> datetime:
    """Read START=<epoch> printed inside the container.

    The container shares its clock with Filebeat; the Mac itself may not.
    """
    match = re.search(r"^START=(\d+\.\d+)$", output, re.MULTILINE)
    if not match:
        raise ValueError("the container did not report a start time")
    return datetime.fromtimestamp(float(match.group(1)), tz=timezone.utc)


# pgrep also finds zombies. The container's first process never clears them, so a
# stopped rsyslogd stays listed forever and looks as if it were still running.
PREPARE = r"""
alive() { ps -C "$1" -o stat= | grep -qv '^Z'; }
conf=/etc/rsyslog.d/50-default.conf
if grep -q '^#cron' "$conf"; then
    sed -i 's/^#cron\.\*/cron.*/' "$conf"
    pkill -x rsyslogd
    for _ in $(seq 50); do alive rsyslogd || break; sleep 0.2; done
fi
alive rsyslogd || { rm -f /run/rsyslogd.pid; rsyslogd; }
alive cron || { rm -f /run/crond.pid /var/run/crond.pid; cron; }
sleep 1
alive rsyslogd && alive cron
"""


def prepare_lab(run) -> None:
    """Send cron messages to cron.log and make sure both daemons are alive."""
    ok, _, error = run(PREPARE)
    if not ok:
        raise SystemExit(f"cron or rsyslog did not start: {error}")


def check_logging(scenario: Scenario, run, collector, timeout: int = 90) -> None:
    """Stop before the first trial if logs are not reaching Elasticsearch."""
    from benchmark.collector import CollectionWindow

    marker = f"check{uuid.uuid4().hex[:8]}"
    facility = "auth" if "auth" in scenario.log_types else "cron"
    ok, out, error = run(f"date +START=%s.%N; logger -p {facility}.info {marker}")
    if not ok:
        raise SystemExit(f"could not write a test log line: {error.strip()}")
    start = start_time_from(out)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        docs = collector.collect_logs(
            CollectionWindow(start, start + timedelta(seconds=timeout + SETTLE_SECONDS)),
            log_types=list(scenario.log_types),
        )
        if any(marker in d.get("message", "") for d in docs or []):
            print("Logging check passed: a test line reached Elasticsearch.", flush=True)
            return
        time.sleep(3)
    raise SystemExit(
        f"Logging check failed: a test line did not arrive within {timeout}s. "
        "No trials were run."
    )


def run_trial(
    number: int, scenario: Scenario, rule: SigmaRule, run, collector
) -> tuple[list[Result], int]:
    from benchmark.collector import CollectionWindow

    control = f"ok{uuid.uuid4().hex[:8]}"
    attacks: list[Attack] = []
    if scenario.random_start:
        time.sleep(random.uniform(0, scenario.random_start))
    try:
        for variant in scenario.variants:
            attack = Attack(variant.name, f"bm{uuid.uuid4().hex[:8]}", None)
            attacks.append(attack)
            ok, out, error = run(
                "date +START=%s.%N; " + variant.attack.replace("{m}", attack.marker)
            )
            if ok:
                attack.start = start_time_from(out)
            else:
                attack.error = error.strip() or "no error text"
        ok, out, error = run("date +START=%s.%N; " + scenario.control.replace("{m}", control))
        if not ok:
            raise RuntimeError(f"control action failed: {error.strip()}")
        last = start_time_from(out)
        first = min((a.start for a in attacks if a.start), default=last)
        longest = max(scenario.windows) + SETTLE_SECONDS
        time.sleep(longest + INDEX_SECONDS)
        # Look past the longest window: a late line is a miss, not broken logging
        docs = collector.collect_logs(
            CollectionWindow(first, last + timedelta(seconds=longest)),
            log_types=list(scenario.log_types),
        )
        return evaluate(number, scenario, rule, docs, attacks, control)
    finally:
        for attack, variant in zip(attacks, scenario.variants):
            run(variant.cleanup.replace("{m}", attack.marker))
        run(scenario.control_cleanup.replace("{m}", control))


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("technique", choices=sorted(SCENARIOS))
    parser.add_argument("--trials", type=int, default=10)
    parser.add_argument("--rule", type=Path, help="test this rule instead of the default")
    parser.add_argument("--output", type=Path, default=Path("results"))
    args = parser.parse_args(argv)
    if args.trials < 1:
        parser.error("--trials must be at least 1")

    from benchmark.collector import AlertCollector
    from benchmark.runner import AttackRunner

    scenario = SCENARIOS[args.technique]
    rule_path = args.rule or RULES / scenario.rule
    rule = SigmaRule.load(rule_path)
    run = AttackRunner().execute_command
    collector = AlertCollector()
    if not collector.wait_for_elasticsearch():
        raise SystemExit("Elasticsearch is not reachable. Start the lab with: make up")
    prepare_lab(run)
    check_logging(scenario, run, collector)

    results: list[Result] = []
    unexplained = 0
    for number in range(1, args.trials + 1):
        trial, extra = run_trial(number, scenario, rule, run, collector)
        results += trial
        unexplained += extra
        longest = str(max(scenario.windows))
        caught = sum(r.caught.get(longest, False) for r in trial)
        skipped = sum(r.status != "EVALUATED" for r in trial)
        print(
            f"[{number}/{args.trials}] caught {caught} of {len(trial)} variants "
            f"within {longest}s, {skipped} not evaluated",
            flush=True,
        )

    rows = summarise(scenario, results)
    report = to_markdown(args.technique, scenario, rule, args.trials, rows, unexplained)
    args.output.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = args.output / f"repeat_{args.technique.replace('.', '')}_{stamp}.json"
    path.write_text(
        json.dumps(
            {
                "technique": args.technique,
                "rule": rule.title,
                "rule_file": str(rule_path.name),
                "rule_text": rule_path.read_text(),
                "trials": args.trials,
                "unexplained_matches": unexplained,
                "summary": rows,
                "results": [asdict(r) for r in results],
            },
            indent=2,
        )
    )
    path.with_suffix(".md").write_text(report)
    print("\n" + report)
    print(f"Saved to {path} and {path.with_suffix('.md')}")


if __name__ == "__main__":
    main()
