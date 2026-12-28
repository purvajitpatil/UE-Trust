#!/usr/bin/env python3
"""False alarms on normal behaviour recorded by someone else.

The testbed this project extends publishes weeks of registrations and cell
changes of its own UEs, collected through free5GC by the same AMF notifications.
None of it is an attack, so every alarm is a false one. Get the data with

    git clone --depth 1 https://github.com/HenokDanielbfg/5g-testbed-conference

It holds no attacks and no authentication events, so it says nothing about how
many attacks would be found.
"""

import argparse
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from uetrust import features, trust                      # noqa: E402
from uetrust.model import Bundle                         # noqa: E402
from uetrust.schema import CLASSES                       # noqa: E402
from uetrust.topology import Topology                    # noqa: E402
from uetrust.train import replay_trust                   # noqa: E402

# Cell positions from that repository's gNB configurations.
CELLS = Topology({"000000030": {"tac": 4, "x": 5, "y": 170}, "000000040": {"tac": 3, "x": 5, "y": 5},
                  "000000050": {"tac": 2, "x": 170, "y": 5}, "000000060": {"tac": 1, "x": 170, "y": 170}})


def load(folder: Path) -> pd.DataFrame:
    def stamp(s):
        return (pd.to_datetime(s, format="ISO8601") - pd.Timestamp(0)) / pd.Timedelta(seconds=1)

    loc = pd.read_csv(folder / "df_location.csv", dtype=str)
    reg = pd.read_csv(folder / "df_reg.csv", dtype=str)
    ev = pd.concat([
        pd.DataFrame({"ts": stamp(loc["time"]), "supi": "imsi-" + loc["supi"],
                      "event": "LOC_UPDATE", "cell": loc["NrCellId"]}),
        pd.DataFrame({"ts": stamp(reg["timestamp"]), "supi": reg["supi"], "cell": "",
                      "event": reg["state_desc"].map({"active": "REG_ACCEPT", "inactive": "DEREG_REQ"})}),
    ])
    return ev.assign(capture=folder.name)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("repo", type=Path)
    p.add_argument("--bundle", default="artifacts/bundle.joblib")
    a = p.parse_args()
    ev = pd.concat([load(f) for f in sorted((a.repo / "core dataset").iterdir()) if (f / "df_reg.csv").exists()])
    meta, X = features.windows(ev, CELLS)
    b = Bundle.load(a.bundle)
    proba, anomaly = b.proba(X), b.anomaly(X)
    t = replay_trust(meta, b.risk(proba, anomaly))
    named = pd.Series(b.verdict_names(proba, anomaly))
    print(f"{len(ev)} events, {meta['supi'].nunique()} UEs, {len(meta)} active windows of 5 s")
    print(f"windows called an attack: {(proba.argmax(1) != CLASSES.index('normal')).mean():.2%}")
    print(f"windows below trusted: {(t < trust.TRUSTED).mean():.2%}, malicious: {(t < trust.MALICIOUS).mean():.2%}")
    print("verdicts:", named.value_counts().to_dict())


if __name__ == "__main__":
    main()
