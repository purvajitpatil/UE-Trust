"""Reads telemetry CSVs into the shared event form.

Understands the testbed's raw telemetry file (25 columns without a header, plus
the short 6-column rows mixed into it) and this project's own CSV.
"""

from __future__ import annotations

import csv
from datetime import datetime
from pathlib import Path

import pandas as pd

from .schema import CLASSES, CODE, NORMAL, UNSEEN

FIELDS = ["ts", "supi", "event", "cell", "cause", "label", "source"]

# Columns of the testbed file, named from the values visible in the slides.
RAW = ["time", "supi", "nf", "event", "cell", "tac", "rsrp", "rsrq", "sinr", "source_cell",
       "target_cell", "old_tac", "new_tac", "result", "rm_state", "cm_state", "lat", "lon",
       "gnb", "plmn", "cause", "count", "extra_1", "extra_2", "label"]
SHORT_ROW = 6

# Testbed names that differ from ours. None: a step of a procedure that is
# already counted once under another name.
RENAME = {
    "AUTH_INIT_PROC": None, "AUTH_CONFIRM": None, "PDU_EST": None,
    "PDU_EST_SUCC": "PDU_EST", "SEAMLESS_HO_INIT": "HO_INIT", "SEAMLESS_HO_COMP": "HO_COMP",
}


def parse_time(text: str) -> float:
    """Unix seconds. Times without a zone are local to this machine."""
    return datetime.fromisoformat(text).timestamp()


def parse_row(row: list[str]) -> dict | None:
    """One line of the testbed file, or None if it carries nothing we use."""
    if len(row) not in (len(RAW), SHORT_ROW):
        raise ValueError(f"expected {len(RAW)} or {SHORT_ROW} columns, found {len(row)}")
    r = dict(zip(RAW, (x.strip() for x in row)))
    event = RENAME.get(r["event"], r["event"])
    if event is None:
        return None
    if event not in CODE:
        raise ValueError(f"unknown event {r['event']!r}")
    supi = r["supi"] if r["supi"].startswith("imsi-") else "imsi-" + r["supi"]
    # The result column says "Success" even for AUTH_FAIL, so it is not read.
    return {"ts": parse_time(r["time"]), "supi": supi, "event": event, "cell": r["cell"],
            "cause": r.get("cause", ""), "label": r.get("label", ""), "source": "testbed"}


def is_raw(first_row: list[str]) -> bool:
    return len(first_row) in (len(RAW), SHORT_ROW) and first_row[0][:4].isdigit()


def read(path, default_label=None) -> pd.DataFrame:
    """All events of a file. Rows that cannot be used are counted in
    `.attrs["skipped"]`, with one example of each reason."""
    path = Path(path)
    skipped: dict[str, int] = {}
    with open(path, newline="") as f:
        first = next(csv.reader(f), None)
        if first is None:
            raise ValueError(f"{path} is empty")
        if not is_raw(first) and "event" not in first:
            raise ValueError(f"{path}: neither the testbed's telemetry nor an event CSV")
        if is_raw(first):
            f.seek(0)
            rows = []
            for row in csv.reader(f):
                if not row or row[0] in ("timestamp", "time", "ts"):
                    continue
                try:
                    if (e := parse_row(row)) is not None:
                        rows.append(e)
                except ValueError as err:
                    skipped[str(err)] = skipped.get(str(err), 0) + 1
            df = pd.DataFrame(rows, columns=FIELDS)
        else:
            df = pd.read_csv(path, dtype={"cell": str, "supi": str, "label": str}, keep_default_na=False)
    if "label" in df:
        blank = df["label"] == ""
        if default_label is not None:
            df.loc[blank, "label"] = default_label
        elif blank.all():
            df = df.drop(columns="label")
        elif blank.any():
            skipped["row without a label"] = int(blank.sum())
            df = df[~blank]
    if "label" in df:
        unknown = set(df["label"]) - set(CLASSES) - set(UNSEEN)
        if unknown:
            raise ValueError(f"{path}: unknown labels {sorted(unknown)}; expected {CLASSES}")
    df["capture"] = path.stem
    df = df.sort_values("ts", kind="stable").reset_index(drop=True)
    df.attrs["skipped"] = skipped
    return df


def check(df: pd.DataFrame, topo) -> list[str]:
    """Problems in a capture that would mislead training."""
    notes = [f"skipped {n} rows: {why}" for why, n in df.attrs.get("skipped", {}).items()]
    unknown = set(df["cell"]) - set(topo.ids) - {""}
    if unknown:
        notes.append(f"cells missing from the topology file, so they have no distance: {sorted(unknown)}")
    if "label" in df:
        kinds = df[df["label"] != NORMAL].groupby("label")["supi"].nunique()
        for label in CLASSES[1:]:
            if kinds.get(label, 0) < 3:
                notes.append(f"{label}: {kinds.get(label, 0)} UEs; training needs at least 3")
    return notes
