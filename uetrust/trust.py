"""Turns per-window risk into a trust score from 0 to 100.

Trust drops quickly and recovers slowly, so an attacker cannot buy trust back
with a few quiet seconds. A UE starts below full trust because nothing is
known about it yet.
"""

INITIAL = 75.0
FALL = 0.30     # share of the gap closed per window when risk rises
RISE = 0.03     # and when it falls
TRUSTED, MALICIOUS = 70.0, 40.0

# Levels and responses from the project notes.
ACTIONS = {
    "trusted": "no re-authentication",
    "uncertain": "re-authenticate",
    "malicious": "deny",
}


def update(previous: float | None, risk: float) -> float:
    previous = INITIAL if previous is None else previous
    target = 100.0 * (1.0 - min(max(risk, 0.0), 1.0))
    rate = FALL if target < previous else RISE
    return previous + rate * (target - previous)


def level(score: float) -> str:
    if score >= TRUSTED:
        return "trusted"
    return "uncertain" if score >= MALICIOUS else "malicious"
