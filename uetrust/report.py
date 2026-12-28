"""Scores a finished capture and, if it is labelled, compares with the labels."""

from __future__ import annotations

import argparse

import pandas as pd

from . import events, features, trust
from .model import Bundle
from .schema import NORMAL
from .train import replay_trust


def report(df: pd.DataFrame, b: Bundle) -> pd.DataFrame:
    """One row per UE, least trusted first."""
    meta, X = features.windows(df, b.topology)
    proba, anomaly = b.proba(X), b.anomaly(X)
    meta["trust"] = replay_trust(meta, b.risk(proba, anomaly))
    meta["verdict"] = b.verdict_names(proba, anomaly)
    rows = []
    for _, g in meta.groupby("ue", sort=False):
        alarms = g.loc[g["verdict"] != NORMAL, "verdict"]
        row = {"ue": g["supi"].iloc[0], "windows": len(g), "lowest trust": round(g["trust"].min(), 1),
               "worst level": trust.level(g["trust"].min()),
               "detected": alarms.mode().iloc[0] if len(alarms) else NORMAL}
        if "label" in g:
            truth = g.loc[g["label"] != NORMAL, "label"]
            row["label in file"] = truth.mode().iloc[0] if len(truth) else NORMAL
        rows.append(row)
    return pd.DataFrame(rows).sort_values("lowest trust", ignore_index=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("file", help="the testbed's telemetry CSV, or this project's own event CSV")
    p.add_argument("--bundle", default="artifacts/bundle.joblib")
    a = p.parse_args()
    b, df = Bundle.load(a.bundle), events.read(a.file)
    for note in events.check(df, b.topology):
        print("note:", note)
    out = report(df, b)
    print(out.to_string(index=False))
    if "label in file" in out:
        same = (out["detected"] == out["label in file"]).sum()
        print(f"\nmost frequent verdict matches the file's label for {same} of {len(out)} UEs")
    if "synthetic" in b.meta["data_source"]:
        print("the model was trained on synthetic data")


if __name__ == "__main__":
    main()
