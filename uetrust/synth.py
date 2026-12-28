"""Synthetic control-plane events for UEs of a small free5GC + UERANSIM testbed.

Everything here is invented. Normal UEs follow what the testbed's telemetry shows
(a location report every few seconds from one cell) mixed with movement, idle
periods, broken SIMs and poor coverage, so that normal is not trivially calm.
Attack rates are drawn from wide ranges that reach down into normal behaviour.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np
import pandas as pd

from .schema import NORMAL, SUBSCRIPTION_EVENTS
from .topology import Topology

PROFILES = {"stationary": .34, "walker": .20, "commuter": .14, "idle_iot": .12,
            "poor_coverage": .12, "misprovisioned": .08}
MIX = {NORMAL: .40, "reg_flood": .11, "brute_force": .11, "impossible_travel": .11,
       "ping_pong": .11, "spoofing": .11, "imsi_catching": .05}


class _UE:
    """Appends events; `cell` is where the genuine device is."""

    def __init__(self, rng, topo: Topology):
        self.rng, self.topo = rng, topo
        self.cell = int(rng.integers(len(topo.ids)))
        self.rows: list[tuple] = []

    def add(self, t, event, cell=None, cause=""):
        self.rows.append((t, event, self.topo.ids[self.cell if cell is None else cell], cause))

    def register(self, t, cell=None, ok=True, pdu=True):
        r = self.rng
        self.add(t, "REG_REQ", cell)
        self.add(t + r.uniform(.01, .06), "AUTH_INIT", cell)
        if not ok:
            self.add(t + r.uniform(.07, .15), "AUTH_FAIL", cell,
                     r.choice(["MAC_FAILURE", "SYNCH_FAILURE"]))
            return
        self.add(t + r.uniform(.07, .12), "AUTH_SUCC", cell)
        self.add(t + r.uniform(.13, .25), "REG_ACCEPT", cell)
        self.add(t + r.uniform(.25, .3), "LOC_UPDATE", cell)
        if pdu:
            self.add(t + r.uniform(.3, .5), "PDU_EST", cell)
            self.add(t + r.uniform(.5, .55), "CM_CONNECTED", cell)

    def handover(self, t, to):
        self.add(t, "HO_INIT", to)
        done = t + self.rng.uniform(.05, 1.6)
        self.add(done, "HO_COMP", to)
        self.add(done + .05, "LOC_UPDATE", to)
        self.cell = to

    def other(self, cell=None, far=False):
        cell = self.cell if cell is None else cell
        d = self.topo.distance[cell]
        choices = np.flatnonzero(d >= d.max() - 1) if far else np.flatnonzero(d > 0)
        return int(self.rng.choice(choices))


def _normal(u: _UE, profile, t0, t1):
    r = u.rng
    if profile == "misprovisioned":
        t = t0 + r.uniform(0, 20)
        while t < t1:
            # Five tries about 10 to 16 s apart, then a long back-off (TS 24.501).
            for _ in range(5):
                if t < t1:
                    u.register(t, ok=False)
                t += r.uniform(10, 16)
            t += r.uniform(60, 720)
        return
    t = t0 + r.uniform(0, 60)
    u.register(t)
    period = r.uniform(2, 12)
    if profile == "idle_iot" or r.random() < .25:
        period = r.uniform(60, 600)       # reports only when something happens
    move = {"walker": r.uniform(90, 700), "commuter": r.uniform(12, 90)}.get(profile, 1e9)
    next_move, next_report = t + r.exponential(move) + 6, t + period
    trouble = {"poor_coverage": r.uniform(60, 400), "idle_iot": 1e9}.get(profile, r.uniform(1500, 9000))
    next_trouble, next_idle = t + r.exponential(trouble), t + r.uniform(30, 300)
    idle_every = r.uniform(40, 300) if profile == "idle_iot" else r.uniform(200, 2000)
    with_ho = r.random() < .7
    while True:
        t = min(next_move, next_report, next_trouble, next_idle)
        if t >= t1:
            return
        if t == next_report:
            u.add(t, "LOC_UPDATE")
            next_report = t + period * r.uniform(.9, 1.1)
        elif t == next_move:
            to = u.other()
            if with_ho:
                u.handover(t, to)
            else:                         # mobility registration after moving
                u.cell = to
                u.add(t, "REG_REQ")
                u.add(t + r.uniform(.05, .2), "REG_ACCEPT")
                u.add(t + .25, "LOC_UPDATE")
            next_move = t + max(6, r.exponential(move))
        elif t == next_idle:
            u.add(t, "CM_IDLE")
            u.add(t + r.uniform(2, 30), "CM_CONNECTED")
            next_idle = t + max(30, r.exponential(idle_every))
        else:
            kind = r.random()
            if kind < .45:                # drops off and registers again
                for _ in range(int(r.integers(1, 5))):
                    if r.random() < .5:
                        u.add(t, "DEREG_REQ")
                    t += r.uniform(1, 12)
                    u.register(t)
                    t += r.uniform(1, 8)
            elif kind < .75:              # between two cells for a moment
                home, there = u.cell, u.other()
                for i in range(int(r.integers(2, 6))):
                    u.handover(t, there if i % 2 == 0 else home)
                    t += r.uniform(2, 12)
            else:                         # a sequence number out of step
                u.register(t, ok=False)
                u.register(t + r.uniform(.3, 1.5))
            next_trouble = t + r.exponential(trouble)


def _attack(u: _UE, kind, t0, t1):
    r, t = u.rng, t0
    if kind == "reg_flood":
        gap = np.exp(r.uniform(np.log(.2), np.log(6)))
        polite = r.random() < .6
        while t < t1:
            u.register(t, pdu=r.random() < .5)
            t += gap * r.uniform(.6, 1.4) + .3
            if polite:
                u.add(t, "DEREG_REQ")
                t += gap * r.uniform(.1, .5)
    elif kind == "brute_force":
        gap = np.exp(r.uniform(np.log(.4), np.log(8)))
        while t < t1:
            u.register(t, ok=False)
            t += gap * r.uniform(.7, 1.3) + .15
    elif kind == "impossible_travel":
        while t < t1:
            u.add(t, "LOC_UPDATE")
            t += r.uniform(.2, 3.5)
            u.cell = u.other(far=r.random() < .6)
            if r.random() < .35:
                u.add(t, "REG_REQ")
            u.add(t + .05, "LOC_UPDATE")
            for _ in range(int(r.integers(1, 5))):     # stays a moment
                t += r.uniform(2, 7)
                u.add(t, "LOC_UPDATE")
    elif kind == "ping_pong":
        home, there, i = u.cell, u.other(), 0
        gap = r.uniform(1.5, 8)
        while t < t1:
            u.handover(t, there if i % 2 == 0 else home)
            t += gap * r.uniform(.8, 1.2) + .2
            i += 1
    elif kind == "spoofing":                            # a clone active elsewhere
        clone, gap = u.other(), np.exp(r.uniform(np.log(.8), np.log(10)))
        u.register(t, clone)
        while t < t1:
            t += gap * r.uniform(.5, 1.5)
            if r.random() < .2:
                u.register(t, clone, ok=r.random() < .8)
            else:
                u.add(t, "LOC_UPDATE", clone)
            u.add(t + r.uniform(.1, gap), "LOC_UPDATE")
    elif kind == "imsi_catching":                       # churn without movement
        gap = r.uniform(.8, 4)
        while t < t1:
            u.add(t, "CM_IDLE")
            t += gap * r.uniform(.5, 1.5)
            u.add(t, "CM_CONNECTED")
            if r.random() < .3:
                u.add(t + .05, "REG_REQ")
            t += gap * r.uniform(.5, 1.5)
    else:
        raise ValueError(kind)


def simulate_ue(seed, supi, profile, seconds, attack=None, start=0.0, onset=0.0, length=0.0,
                view="full", topo=None) -> pd.DataFrame:
    """One UE's events. The attack runs from `onset` for `length` seconds."""
    rng = np.random.default_rng(seed)
    u = _UE(rng, topo or Topology.load())
    if attack == "brute_force" and rng.random() < .4:
        pass                          # the real owner's phone is off
    else:
        _normal(u, profile, start, start + seconds)
    background = len(u.rows)
    if attack:
        # The attack starts wherever the owner is at that moment.
        before = [x for x in u.rows if x[0] <= start + onset]
        if before:
            u.cell = u.topo.index[max(before)[2]]
        _attack(u, attack, start + onset, start + onset + length)
    df = pd.DataFrame(u.rows, columns=["ts", "event", "cell", "cause"])
    df["label"] = [NORMAL] * background + [attack] * (len(u.rows) - background)
    if attack in ("impossible_travel", "ping_pong", "reg_flood", "imsi_catching"):
        # One device does all of this, so its ordinary events pause meanwhile.
        busy = df["ts"].between(start + onset, start + onset + length)
        df = df[~(busy & (df["label"] == NORMAL))]
    if view == "subscription":
        df = df[df["event"].isin(SUBSCRIPTION_EVENTS)]
    df = df[df["ts"] < start + seconds].sort_values("ts", kind="stable").reset_index(drop=True)
    df.insert(1, "supi", supi)
    return df.assign(profile=profile, view=view, source="synthetic")


def generate(n_ues=500, minutes=30, seed=7, mix=None) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    topo, mix = Topology.load(), mix or MIX
    seconds = minutes * 60
    kinds = [k for k, share in mix.items() for _ in range(round(share * n_ues))]
    parts = []
    for i, kind in enumerate(kinds):
        profile = str(rng.choice(list(PROFILES), p=list(PROFILES.values())))
        attack = None if kind == NORMAL else kind
        # A third of the UEs are seen only through AMF and SMF subscriptions.
        # Failed authentications never appear there, so brute force cannot.
        view = "full" if kind == "brute_force" or rng.random() < .65 else "subscription"
        length = float(rng.uniform(40, 300))
        onset = float(rng.uniform(120, seconds - length - 60))
        parts.append(simulate_ue(int(rng.integers(2**32)), f"imsi-20893{i + 1:010d}", profile, seconds,
                                 attack, 1_767_225_600.0, onset, length, view, topo))
    return pd.concat([p for p in parts if len(p)], ignore_index=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--ues", type=int, default=500)
    p.add_argument("--minutes", type=int, default=30)
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--out", default="data/synthetic.csv")
    a = p.parse_args()
    df = generate(a.ues, a.minutes, a.seed)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(a.out, index=False)
    print(f"{len(df)} synthetic events from {df.supi.nunique()} UEs in {a.out}")
    print(df[df.label != NORMAL].groupby("label").supi.nunique().to_string())


if __name__ == "__main__":
    main()
