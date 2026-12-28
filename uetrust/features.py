"""Features, computed the same way for training and for live scoring.

A window's features depend only on events in the HORIZON_S seconds before
its end, so scoring a live buffer of that length gives the training value.

Signal strength (RSRP, RSRQ, SINR), time of day and weekday are left out on
purpose. In a testbed capture they mostly reveal which script wrote the row and
when it ran, so a model would learn those instead of behaviour.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from .schema import CODE, HORIZON_S, LONG_S, NORMAL, PAIR_S, SHORT_S, WINDOW_S
from .topology import Topology

SPANS = {"5s": WINDOW_S, "30s": SHORT_S, "5m": LONG_S}
_COUNTS = {
    "reg_count": ["REG_REQ"], "accept_count": ["REG_ACCEPT"], "dereg_count": ["DEREG_REQ"],
    "auth_count": ["AUTH_INIT"], "auth_fail_count": ["AUTH_FAIL"], "auth_ok_count": ["AUTH_SUCC"],
    "pdu_count": ["PDU_EST"], "connectivity_changes": ["CM_CONNECTED", "CM_IDLE"],
    "handover_count": ["HO_COMP"], "location_reports": ["LOC_UPDATE"],
}


def _span_max(values, lo, hi, empty):
    """max(values[lo:hi]) for many slices at once."""
    out = np.full(len(lo), empty, float)
    ok = hi > lo
    if ok.any():
        pairs = np.stack([lo[ok], hi[ok]], 1).ravel()
        out[ok] = np.maximum.reduceat(np.append(values, -np.inf), pairs)[::2]
    return out


def ue_features(t, code, cell, ends, topo: Topology) -> dict[str, np.ndarray]:
    """Features of one UE at each window end. `t` must be sorted; `cell` is an
    index into the topology, or -1 where unknown."""
    n = len(t)
    after = np.zeros(n)
    after[1:] = np.diff(t)
    paired = np.zeros(n, bool)
    paired[1:] = after[1:] <= PAIR_S

    changed, handover, back = np.zeros(n, bool), np.zeros(n, bool), np.zeros(n, bool)
    dist, speed, gap = np.zeros(n), np.zeros(n), np.full(n, float(PAIR_S))
    where = np.flatnonzero(cell >= 0)
    ho = np.isin(code, [CODE["HO_INIT"], CODE["HO_COMP"]])
    if len(where) > 1:
        a, b = where[:-1], where[1:]
        dt = t[b] - t[a]
        hit = (cell[a] != cell[b]) & (dt <= PAIR_S)
        a, b, dt = a[hit], b[hit], dt[hit]
        changed[b], handover[b] = True, ho[b]
        dist[b] = topo.distance[cell[a], cell[b]]
        gap[b] = dt
        # Reports are at most this precise; without a floor, two events in the
        # same millisecond would give an infinite speed.
        speed[b] = dist[b] / np.maximum(dt, 0.5)
        if len(b) > 1:    # returned to the cell it had just left
            back[b[1:]] = (cell[a[:-1]] == cell[b[1:]]) & (t[b[1:]] - t[a[:-1]] <= PAIR_S)
    jump = changed & ~handover
    registers = np.isin(code, [CODE["REG_REQ"], CODE["REG_ACCEPT"]])

    flags = {name: np.isin(code, [CODE[c] for c in codes]) for name, codes in _COUNTS.items()}
    flags |= {"location_changes": changed, "cell_jumps": jump, "cell_returns": back,
              "duplicate_supi": jump & registers, "event_count": np.ones(n, bool)}
    cum = {k: np.concatenate([[0], np.cumsum(v)]) for k, v in flags.items()}
    g1 = np.concatenate([[0], np.cumsum(np.where(paired, after, 0))])
    g2 = np.concatenate([[0], np.cumsum(np.where(paired, after, 0) ** 2)])
    gn = np.concatenate([[0], np.cumsum(paired)])
    seen = np.zeros((n + 1, len(topo.ids)), int)
    if n:
        seen[1:][where, cell[where]] = 1
        seen = seen.cumsum(0)

    out = {}
    hi = np.searchsorted(t, ends, "right")
    for tag, span in SPANS.items():
        lo = np.searchsorted(t, ends - span, "right")
        for k, c in cum.items():
            out[f"{k}_{tag}"] = c[hi] - c[lo]
        out[f"max_speed_{tag}"] = _span_max(speed, lo, hi, 0)
        if span == WINDOW_S:
            continue
        present = seen[hi] > seen[lo]
        out[f"unique_cells_{tag}"] = present.sum(1)
        out[f"tac_count_{tag}"] = sum(
            present[:, topo.tac == v].any(1).astype(int) for v in np.unique(topo.tac))
        out[f"max_cell_distance_{tag}"] = (
            present[:, :, None] * present[:, None, :] * topo.distance).max((1, 2))
        out[f"min_change_gap_{tag}"] = -_span_max(-gap, lo, hi, -PAIR_S)
        k = np.maximum(gn[hi] - gn[lo], 1)
        mean = (g1[hi] - g1[lo]) / k
        out[f"mean_event_gap_{tag}"] = np.where(gn[hi] > gn[lo], mean, PAIR_S)
        out[f"std_event_gap_{tag}"] = np.sqrt(np.maximum((g2[hi] - g2[lo]) / k - mean ** 2, 0))
        tried = out[f"auth_fail_count_{tag}"] + out[f"auth_ok_count_{tag}"]
        out[f"auth_success_rate_{tag}"] = np.where(
            tried > 0, out[f"auth_ok_count_{tag}"] / np.maximum(tried, 1), 1.0)
    return out


def encode(df: pd.DataFrame, topo: Topology):
    code = df["event"].map(CODE)
    if code.isna().any():
        raise ValueError(f"unknown events: {sorted(df.loc[code.isna(), 'event'].unique())[:5]}")
    cell = df["cell"].map(topo.index).fillna(-1).astype(int)
    return df["ts"].to_numpy(float), code.to_numpy(int), cell.to_numpy()


def window_ends(t) -> np.ndarray:
    """End of every window during which a UE with these event times is live."""
    first = np.floor(t[0] / WINDOW_S) + 1
    last = np.floor(t[-1] / WINDOW_S) + 1
    ends = np.arange(first, last + 1) * WINDOW_S
    recent = np.searchsorted(t, ends, "right") > np.searchsorted(t, ends - LONG_S, "right")
    return ends[recent].astype(float)


def windows(events: pd.DataFrame, topo: Topology | None = None):
    """(meta, X) with one row per UE and window. `events` may cover several
    captures; a UE is one SUPI within one capture."""
    topo = topo or Topology.load()
    events = events.copy()
    if "capture" not in events:
        events["capture"] = ""
    events = events.sort_values(["capture", "supi", "ts"], kind="stable")
    metas, xs = [], []
    for (capture, supi), g in events.groupby(["capture", "supi"], sort=False):
        t, code, cell = encode(g, topo)
        ends = window_ends(t)
        xs.append(pd.DataFrame(ue_features(t, code, cell, ends, topo)))
        meta = pd.DataFrame({"ue": f"{capture}/{supi}", "supi": supi, "ts": ends})
        if "label" in g:
            labels = g["label"].to_numpy(object)
            attack = np.flatnonzero(labels != NORMAL)
            # A window carries the attack seen in the last SHORT_S seconds.
            i = np.searchsorted(t[attack], ends, "right") - 1
            meta["label"] = NORMAL
            meta["after_attack"] = i >= 0
            if len(attack):
                live = (i >= 0) & (t[attack][i.clip(0)] > ends - SHORT_S)
                meta.loc[live, "label"] = labels[attack][i[live]]
        for c in ("source", "profile", "view"):
            if c in g:
                meta[c] = g[c].iloc[0]
        metas.append(meta)
    if not xs:
        raise ValueError("no events")
    return pd.concat(metas, ignore_index=True), pd.concat(xs, ignore_index=True).astype(float)


def latest(events: list[dict], end: float, topo: Topology) -> pd.DataFrame:
    """Features of one UE's window ending at `end`."""
    df = pd.DataFrame(events, columns=["ts", "event", "cell"])
    df = df[(df["ts"] > end - HORIZON_S) & (df["ts"] <= end)].sort_values("ts", kind="stable")
    t, code, cell = encode(df, topo)
    return pd.DataFrame(ue_features(t, code, cell, np.array([float(end)]), topo)).astype(float)


DESCRIBE = {
    "reg_count": "registration requests", "accept_count": "completed registrations",
    "dereg_count": "deregistrations", "auth_count": "authentications started",
    "auth_fail_count": "failed authentications", "auth_ok_count": "successful authentications",
    "pdu_count": "data sessions set up", "connectivity_changes": "connection state changes",
    "handover_count": "handovers", "location_reports": "location reports",
    "location_changes": "cell changes", "cell_jumps": "cell changes without a handover",
    "cell_returns": "returns to the cell just left",
    "duplicate_supi": "registrations from another cell while attached",
    "event_count": "signalling events", "max_speed": "fastest implied movement (m/s)",
    "unique_cells": "different cells", "tac_count": "different tracking areas",
    "max_cell_distance": "largest distance between cells used (m)",
    "min_change_gap": "shortest time between cells (s)",
    "mean_event_gap": "average time between events (s)",
    "std_event_gap": "irregularity of event timing (s)",
    "auth_success_rate": "share of authentications that succeeded",
}
_WORDS = {"5s": "last 5 s", "30s": "last 30 s", "5m": "last 5 min"}


def describe(name: str) -> str:
    base, _, tag = name.rpartition("_")
    return f"{DESCRIBE.get(base, base)}, {_WORDS[tag]}" if tag in _WORDS else name
