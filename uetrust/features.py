"""Features, computed the same way for training and for live scoring.

Every feature depends on at most HISTORY windows, so scoring the last HISTORY
windows of a UE gives exactly the value it had in training.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from .schema import COUNTERS, CONTROL

SHORT = 6      # 60 s
HISTORY = 30   # 5 min
_SUMMED = [c for c in CONTROL if c != "gnb_count"]
_FAIL = ["auth_sync_failures", "auth_mac_failures", "auth_res_failures"]


def _one(g: pd.DataFrame) -> pd.DataFrame:
    out = {}
    long = g[_SUMMED].rolling(HISTORY, min_periods=1).sum()
    short = g[_SUMMED].rolling(SHORT, min_periods=1).sum()
    for c in _SUMMED:
        out[f"{c}_1m"] = short[c]
        out[f"{c}_5m"] = long[c]
    for tag, s in (("1m", short), ("5m", long)):
        fails = s[_FAIL].sum(axis=1)
        out[f"auth_fail_ratio_{tag}"] = fails / s["auth_requests"].clip(lower=1)
        out[f"accept_ratio_{tag}"] = s["reg_accepts"] / s["reg_requests"].clip(lower=1)
        out[f"displace_ratio_{tag}"] = s["implicit_deregs"] / s["contexts_opened"].clip(lower=1)
    out["gnb_max_1m"] = g["gnb_count"].rolling(SHORT, min_periods=1).max()
    out["gnb_max_5m"] = g["gnb_count"].rolling(HISTORY, min_periods=1).max()
    active = (g["reg_requests"] > 0).astype(float)
    out["active_windows_5m"] = active.rolling(HISTORY, min_periods=1).sum()

    for d in ("ul", "dl"):
        x = np.log1p(g[f"{d}_bytes"].astype(float))
        out[f"{d}_log_bytes"] = x
        out[f"{d}_log_bytes_1m"] = np.log1p(
            g[f"{d}_bytes"].astype(float).rolling(SHORT, min_periods=1).mean())
        out[f"{d}_vs_own_median"] = x - x.rolling(HISTORY, min_periods=1).median()
        out[f"{d}_packet_size"] = g[f"{d}_bytes"] / g[f"{d}_packets"].clip(lower=1)
    out["ul_share"] = g["ul_bytes"] / (g["ul_bytes"] + g["dl_bytes"]).clip(lower=1)
    return pd.DataFrame(out, index=g.index)


def compute(df: pd.DataFrame) -> pd.DataFrame:
    """Features for every row of `df`, in the row order of `df`."""
    missing = [c for c in COUNTERS if c not in df]
    if missing:
        raise ValueError(f"telemetry is missing columns: {missing}")
    df = df.sort_values(["supi", "ts"], kind="stable")
    parts = [_one(g) for _, g in df.groupby("supi", sort=False)]
    return pd.concat(parts).sort_index()


def latest(windows: list[dict]) -> pd.DataFrame:
    """Features for the newest of one UE's windows."""
    df = pd.DataFrame(windows).reindex(columns=["ts", *COUNTERS]).fillna(0)
    df = df.sort_values("ts").tail(HISTORY)
    return _one(df).tail(1)


DESCRIBE = {
    "reg_requests": "registration attempts", "reg_accepts": "accepted registrations",
    "reg_rejects": "rejected registrations", "auth_requests": "authentication challenges",
    "auth_sync_failures": "sequence-number failures", "auth_mac_failures": "MAC failures",
    "auth_res_failures": "wrong authentication responses",
    "auth_resync_rejects": "refused resynchronisations",
    "auth_rejects": "authentication rejects", "deregistrations": "deregistrations",
    "implicit_deregs": "sessions displaced by a second registration",
    "contexts_opened": "signalling contexts opened", "pdu_requests": "data session requests",
    "auth_fail_ratio": "share of authentications that failed",
    "accept_ratio": "share of registrations accepted",
    "displace_ratio": "share of contexts that displaced a live one",
    "gnb_max": "most gNBs used at once", "active_windows": "10 s windows with registrations",
    "ul_log_bytes": "uplink volume (log)", "dl_log_bytes": "downlink volume (log)",
    "ul_vs_own_median": "uplink compared with this UE's usual level",
    "dl_vs_own_median": "downlink compared with this UE's usual level",
    "ul_packet_size": "uplink bytes per packet", "dl_packet_size": "downlink bytes per packet",
    "ul_share": "uplink share of traffic",
}


def describe(name: str) -> str:
    for suffix, words in (("_1m", ", last minute"), ("_5m", ", last 5 minutes")):
        if name.endswith(suffix):
            return DESCRIBE.get(name[:-3], name[:-3]) + words
    return DESCRIBE.get(name, name)
