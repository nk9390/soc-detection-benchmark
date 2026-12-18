"""The attack variants used by benchmark.repeat.

{m} is the marker that makes each attack unique. `idea` says what the variant
tests. It is a design note, not a result.
"""

from dataclasses import dataclass

_PAYLOAD = "printf '#!/bin/sh\\nexit 0\\n' > {path} && chmod +x {path} && "
_TAB = "echo '{job}' >> /etc/crontab"
_UNTAB = "sed -i '/{m}/d' /etc/crontab"


@dataclass(frozen=True)
class Variant:
    name: str
    idea: str
    attack: str
    cleanup: str


@dataclass(frozen=True)
class Scenario:
    name: str
    rule: str
    windows: tuple[int, ...]
    log_types: tuple[str, ...]
    variants: tuple[Variant, ...]
    control: str  # harmless action whose log line proves logging works
    control_cleanup: str = "true"
    random_start: int = 0  # cron works by the minute, so vary the start


def _cron_file(name: str, idea: str, path: str) -> Variant:
    return Variant(
        name,
        idea,
        _PAYLOAD.replace("{path}", path) + _TAB.replace("{job}", f"* * * * * root {path}"),
        f"{_UNTAB}; rm -f {path}",
    )


CRON = Scenario(
    name="Cron",
    rule="cron_job_from_temp_dir.yml",
    windows=(15, 30, 45, 65),
    log_types=("cron", "syslog"),
    random_start=60,
    control="echo '* * * * * root /bin/true {m}' >> /etc/crontab",
    control_cleanup=_UNTAB,
    variants=(
        _cron_file("crontab_tmp", "Baseline: system crontab, file in /tmp", "/tmp/{m}.sh"),
        _cron_file("crontab_shm", "File kept in memory, in /dev/shm", "/dev/shm/{m}.sh"),
        Variant(
            "cron_d_tmp",
            "Job placed in /etc/cron.d instead of the crontab",
            _PAYLOAD.replace("{path}", "/tmp/{m}.sh")
            + "echo '* * * * * root /tmp/{m}.sh' > /etc/cron.d/{m}",
            "rm -f /etc/cron.d/{m} /tmp/{m}.sh",
        ),
        Variant(
            "user_crontab_tmp",
            "Job placed in a user's own crontab",
            _PAYLOAD.replace("{path}", "/tmp/{m}.sh")
            + "(crontab -l 2>/dev/null; echo '* * * * * /tmp/{m}.sh') | crontab -",
            "crontab -l 2>/dev/null | sed '/{m}/d' | crontab -; rm -f /tmp/{m}.sh",
        ),
        _cron_file(
            "trusted_path", "File hidden among normal programs", "/usr/local/bin/{m}"
        ),
        Variant(
            "inline_base64",
            "No file at all: an encoded command inside the job",
            _TAB.replace("{job}", "* * * * * root echo dHJ1ZQ== | base64 -d | sh # {m}"),
            _UNTAB,
        ),
        Variant(
            "dormant",
            "Job that runs once a year, so it stays quiet during the trial",
            _PAYLOAD.replace("{path}", "/tmp/{m}.sh")
            + _TAB.replace("{job}", "0 4 1 7 * root /tmp/{m}.sh"),
            f"{_UNTAB}; rm -f /tmp/{{m}}.sh".replace("{{m}}", "{m}"),
        ),
    ),
)

ACCOUNT = Scenario(
    name="Local Account",
    rule="local_account_created.yml",
    windows=(5, 15),
    log_types=("auth",),
    control="logger -p auth.info control {m}",
    variants=(
        Variant(
            "useradd_system",
            "Baseline: useradd, system account",
            "useradd -M -N -r -s /bin/bash {m}",
            "userdel {m}",
        ),
        Variant(
            "useradd_normal",
            "useradd, ordinary-looking account",
            "useradd -M -N {m}",
            "userdel {m}",
        ),
        Variant(
            "useradd_uid0",
            "useradd, account with root's user ID",
            "useradd -M -N -o -u 0 {m}",
            "sed -i '/^{m}:/d' /etc/passwd /etc/shadow",
        ),
        Variant(
            "newusers_batch",
            "Account created by the batch tool instead of useradd",
            "echo '{m}:x7Kq-lab-only:::::/bin/bash' | newusers",
            "userdel {m}; groupdel {m} 2>/dev/null",
        ),
        Variant(
            "passwd_edit",
            "Account written straight into /etc/passwd, no tool used",
            "echo '{m}:x:64999:100::/nonexistent:/bin/bash' >> /etc/passwd",
            "sed -i '/^{m}:/d' /etc/passwd",
        ),
    ),
)

SCENARIOS = {"T1053.003": CRON, "T1136.001": ACCOUNT}
