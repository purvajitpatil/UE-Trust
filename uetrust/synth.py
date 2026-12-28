"""Synthetic UE telemetry.

This is NOT testbed data. It exists so that the pipeline can be built and
tested before real captures are available. Rates are assumptions, chosen so
that benign and hostile behaviour overlap:

* benign UEs with a wrongly provisioned SIM fail authentication for minutes,
  which looks like a slow brute force;
* benign UEs in poor coverage re-register while the AMF still holds their old
  context, which looks like a cloned SIM.

Some brute-force victims are switched off, so the core has never seen them
attach or send traffic. Without these, a model learns that "no traffic" means a
broken SIM and ignores an obvious attack on an offline subscriber.

Attack signatures follow what free5GC and UERANSIM do in source: UERANSIM
checks the sequence number before the MAC, so a wrong key shows up as a synch
failure followed by a refused resynchronisation.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from .schema import BRUTE_FORCE, COUNTERS, NORMAL, SPOOFING, WINDOW_S

PROFILES = {
    # share, mean uplink and downlink bytes/s, re-registrations per window,
    # chance that a re-registration displaces a live context
    "phone":           (0.34, 6e3, 6e4, 0.004, 0.10),
    "video":           (0.16, 2e4, 6e5, 0.003, 0.10),
    "iot":             (0.18, 1.5e2, 1e2, 0.006, 0.05),
    "commuter":        (0.14, 5e3, 4e4, 0.060, 0.25),
    "poor_coverage":   (0.12, 2e3, 1.5e4, 0.110, 0.45),
    "misprovisioned":  (0.06, 4e3, 3e4, 0.004, 0.10),
}


class _UE:
    """Accumulates counters for one SUPI, one row per window."""

    def __init__(self, rng: np.random.Generator, profile: str, n: int):
        self.rng, self.profile, self.n = rng, profile, n
        self.c = {k: np.zeros(n) for k in COUNTERS}
        self.label = np.array([NORMAL] * n, dtype=object)
        self.episode = np.zeros(n, dtype=int)
        self.gnbs = [set() for _ in range(n)]
        self.home = 0

    def add(self, name, t, v=1):
        self.c[name][t] += v

    def register_ok(self, t, gnb, displaces=False):
        self.add("reg_requests", t)
        self.add("contexts_opened", t)
        self.add("auth_requests", t)
        self.gnbs[t].add(gnb)
        if displaces:
            self.add("implicit_deregs", t)
        if self.rng.random() < 0.03:  # stale SQN: one resync, which succeeds
            self.add("auth_sync_failures", t)
            self.add("auth_requests", t)
        self.add("reg_accepts", t)
        self.add("pdu_requests", t)

    def register_bad_key(self, t, gnb, p_sync, displaces=False):
        """One attempt with the wrong key."""
        self.add("reg_requests", t)
        self.add("contexts_opened", t)
        self.add("auth_requests", t)
        self.gnbs[t].add(gnb)
        if displaces:
            self.add("implicit_deregs", t)
        if self.rng.random() < p_sync:
            self.add("auth_sync_failures", t)
            self.add("auth_resync_rejects", t)
        else:
            self.add("auth_mac_failures", t)
            self.add("auth_rejects", t)


def _benign(ue: _UE):
    rng, n = ue.rng, ue.n
    _, ul, dl, rereg, p_displace = PROFILES[ue.profile]
    ul *= rng.lognormal(0, 0.6)
    dl *= rng.lognormal(0, 0.6)
    ue.home = int(rng.integers(0, 8))
    start = int(rng.integers(0, max(2, n // 20)))
    online = np.zeros(n, bool)
    online[start:] = True

    # A wrongly provisioned SIM fails for a while, then somebody fixes it.
    if ue.profile == "misprovisioned":
        fixed = min(n - 1, start + int(rng.integers(20, 120)))
        rate = rng.uniform(0.08, 0.9)
        p_sync = 0.95 if rng.random() < 0.6 else 0.1
        for t in range(start, fixed):
            for _ in range(rng.poisson(rate)):
                ue.register_bad_key(t, ue.home, p_sync)
        online[:fixed] = False
        start = fixed
    ue.register_ok(start, ue.home)

    rereg *= rng.lognormal(0, 0.4)
    for t in range(start + 1, n):
        if rng.random() < rereg:
            if ue.profile in ("commuter", "poor_coverage") and rng.random() < 0.6:
                ue.home = (ue.home + int(rng.choice([-1, 1]))) % 8
            burst = 1 + (rng.poisson(1.2) if ue.profile == "poor_coverage" else 0)
            for _ in range(burst):
                displaces = rng.random() < p_displace
                if not displaces:
                    ue.add("deregistrations", t, int(rng.random() < 0.5))
                ue.register_ok(t, ue.home, displaces)

    # On/off traffic with slow drift.
    busy, level = True, 0.0
    quiet = 0.0 if rng.random() < 0.5 else 0.04
    for t in range(n):
        if rng.random() < 0.08:
            busy = not busy
        level = 0.95 * level + rng.normal(0, 0.12)
        if not online[t]:
            continue
        scale = np.exp(level) * (1.0 if busy else quiet) * rng.lognormal(0, 0.5)
        ue.add("ul_bytes", t, ul * WINDOW_S * scale)
        ue.add("dl_bytes", t, dl * WINDOW_S * scale)
    return start


def _mark(ue: _UE, t0, t1, label, episode):
    ue.label[t0:t1] = label
    ue.episode[t0:t1] = episode


def _brute_force(ue: _UE, t0, t1):
    """Repeated key guesses. The rate spans slow and careful to noisy."""
    rate = float(np.clip(ue.rng.lognormal(0.2, 0.9), 0.15, 12))
    p_sync = 0.95 if ue.rng.random() < 0.7 else 0.1
    if ue.rng.random() < 0.4:            # the owner is switched off until later
        for v in ue.c.values():
            v[:t1] = 0
        ue.gnbs[:t1] = [set() for _ in range(t1)]
    gnb = ue.home if ue.rng.random() < 0.5 else 9
    for t in range(t0, t1):
        for _ in range(ue.rng.poisson(rate)):
            ue.register_bad_key(t, gnb, p_sync, displaces=ue.rng.random() < 0.15)


def _spoofing(ue: _UE, t0, t1):
    """Someone else uses this SUPI while its owner is attached."""
    rng = ue.rng
    rate = rng.uniform(0.12, 1.1)
    gnb = 9 if rng.random() < 0.7 else ue.home
    if rng.random() < 0.6:  # cloned SIM with a valid key: the two displace each other
        extra = rng.lognormal(0.2, 0.8)
        for t in range(t0, t1):
            for _ in range(rng.poisson(rate)):
                ue.register_ok(t, gnb, displaces=rng.random() < 0.8)
                if rng.random() < 0.6:
                    ue.register_ok(t, ue.home, displaces=rng.random() < 0.8)
            for k in ("ul_bytes", "dl_bytes"):
                ue.c[k][t] *= 1 + extra * rng.random()
    else:  # claimed SUPI without the key: the owner is knocked off and returns
        p_sync = 0.95 if rng.random() < 0.7 else 0.1
        for t in range(t0, t1):
            for _ in range(rng.poisson(rate)):
                ue.register_bad_key(t, gnb, p_sync, displaces=rng.random() < 0.7)
                if rng.random() < 0.7:
                    ue.register_ok(t, ue.home, displaces=rng.random() < 0.3)


def _signalling_storm(ue: _UE, t0, t1):
    rate = ue.rng.uniform(1.5, 8)
    for t in range(t0, t1):
        for _ in range(ue.rng.poisson(rate)):
            ue.add("deregistrations", t)
            ue.register_ok(t, ue.home)


def _data_flood(ue: _UE, t0, t1):
    rate = ue.rng.uniform(2e6, 2e7)
    for t in range(t0, t1):
        ue.add("ul_bytes", t, rate * WINDOW_S * ue.rng.lognormal(0, 0.2))


ATTACKS = {
    BRUTE_FORCE: _brute_force,
    SPOOFING: _spoofing,
    "signalling_storm": _signalling_storm,
    "data_flood": _data_flood,
}


def simulate_ue(seed, supi, profile, n, attack=None, start_ts=0, onset=None, length=None):
    """Return one UE's telemetry as a DataFrame."""
    ue = _UE(np.random.default_rng(seed), profile, n)
    ready = _benign(ue)
    if attack:
        first = min(max(ready + 5, 30), n - 7)
        t0 = onset if onset is not None else int(ue.rng.integers(first, n - 6))
        t1 = min(n, t0 + (length or int(ue.rng.integers(6, 60))))
        ATTACKS[attack](ue, t0, t1)
        _mark(ue, t0, t1, attack, 1)

    c = ue.c
    c["gnb_count"] = np.array([len(g) for g in ue.gnbs], float)
    for d in ("ul", "dl"):
        size = ue.rng.normal(700, 120, n).clip(80, 1400)
        c[f"{d}_packets"] = np.ceil(c[f"{d}_bytes"] / size)
    df = pd.DataFrame({k: np.rint(v).astype("int64") for k, v in c.items()})
    df.insert(0, "supi", supi)
    df.insert(0, "ts", start_ts + np.arange(1, n + 1) * WINDOW_S)
    df["source"], df["label"] = "synthetic", ue.label
    df["profile"], df["episode"] = profile, ue.episode
    return df


def generate(n_ues=600, windows=360, seed=7, start_ts=1_767_225_600,
             mix=((BRUTE_FORCE, 0.2), (SPOOFING, 0.2),
                  ("signalling_storm", 0.05), ("data_flood", 0.05))):
    """A fleet. `mix` is the share of UEs that suffer each attack."""
    rng = np.random.default_rng(seed)
    names = list(PROFILES)
    share = np.array([PROFILES[p][0] for p in names])
    attacks = [None] * n_ues
    order, i = rng.permutation(n_ues), 0
    for name, frac in mix:
        for j in order[i:i + round(n_ues * frac)]:
            attacks[j] = name
        i += round(n_ues * frac)
    frames = []
    for i in range(n_ues):
        # 208/93 is free5GC's sample PLMN, not a real operator in this context.
        frames.append(simulate_ue(
            seed * 100_003 + i, f"imsi-20893{i + 1:010d}",
            names[rng.choice(len(names), p=share / share.sum())],
            windows, attacks[i], start_ts))
    return pd.concat(frames, ignore_index=True)


if __name__ == "__main__":
    import argparse

    p = argparse.ArgumentParser(description="Generate synthetic UE telemetry")
    p.add_argument("--ues", type=int, default=600)
    p.add_argument("--windows", type=int, default=360)
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--out", default="data/synthetic.csv")
    a = p.parse_args()
    df = generate(a.ues, a.windows, a.seed)
    df.to_csv(a.out, index=False)
    print(f"{len(df)} rows, {df.supi.nunique()} UEs -> {a.out} (synthetic)")
    print(df.label.value_counts().to_string())
