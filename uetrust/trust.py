"""Turns per-window risk into a trust score from 0 to 100.

Trust drops quickly and recovers slowly, so an attacker cannot buy trust back
with a few quiet seconds. A UE starts below full trust because nothing is
known about it yet.
"""

INITIAL = 75.0
FALL = 0.45     # share of the gap closed per window when risk rises
RISE = 0.06     # and when it falls
TRUSTED, UNTRUSTED = 70.0, 40.0

ACTIONS = {
    "trusted": "allow",
    "suspicious": "re-authenticate and monitor",
    "untrusted": "restrict and alert",
}


def update(previous: float | None, risk: float) -> float:
    previous = INITIAL if previous is None else previous
    target = 100.0 * (1.0 - min(max(risk, 0.0), 1.0))
    rate = FALL if target < previous else RISE
    return previous + rate * (target - previous)


def level(score: float) -> str:
    if score >= TRUSTED:
        return "trusted"
    return "suspicious" if score >= UNTRUSTED else "untrusted"
