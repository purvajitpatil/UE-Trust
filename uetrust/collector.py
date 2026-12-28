"""Sends a testbed's telemetry to the NWDAF as events.

Reads either the testbed's own telemetry CSV (preferred: it already holds the
authentication failures that AMF and SMF subscriptions leave out) or the free5GC
log. The log texts match free5GC v3.4.3 source; `RULES` is the only place to
change for another release.
"""

from __future__ import annotations

import argparse
import csv
import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path

import httpx

from . import events
from .schema import NORMAL
from .topology import Topology

ANSI = re.compile(r"\x1b\[[0-9;]*m")
CONSOLE = re.compile(r"^(\S+) \[[A-Z]+\](?:\[[^\]]*\])* ")
FILE_FMT = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')
AU = re.compile(r"AU:(\d+)")
SUPI = re.compile(r"SUPI:(imsi-\d+)")
RAN = re.compile(r"ran_addr:([^\]]+)\]")
NEW_UE = re.compile(r"New RanUe \[RanUeNgapID:-?\d+\]\[AmfUeNgapID:(\d+)\]")
SUCI = re.compile(r"MobileIdentity5GS: SUCI\[(suci-[^\]]+)\]")
PDU = re.compile(r"CHF Selection for SMContext SUPI\[(imsi-\d+)\]")

RULES = [
    ("MobileIdentity5GS: ", "REG_REQ"),
    ("Send Registration Accept", "REG_ACCEPT"),
    ("Send Registration Reject", "REG_REJECT"),
    ("Send Authentication Request", "AUTH_INIT"),
    ("Send Security Mode Command", "AUTH_SUCC"),      # only sent once authentication succeeded
    ("Authentication Failure 5GMM Cause: Synch Failure", "AUTH_FAIL"),
    ("Authentication Failure Cause: Mac Failure", "AUTH_FAIL"),
    ("HRES* Validation Failure", "AUTH_FAIL"),
    ("Handle Deregistration Request(UE Originating)", "DEREG_REQ"),
    ("Handle Service Request", "CM_CONNECTED"),
    ("Handle UEContextReleaseComplete (RAN", "CM_IDLE"),
]


def supi_from_suci(suci: str) -> str:
    """The SUPI if the SUCI uses the null scheme (UERANSIM's default), else the SUCI."""
    p = suci.split("-")   # suci-0-<mcc>-<mnc>-<routing>-<scheme>-<key id>-<msin>
    return f"imsi-{p[2]}{p[3]}{p[7]}" if len(p) == 8 and p[1] == "0" and p[5] == "0" else suci


def split_line(line: str):
    """(epoch seconds, fields, message), or None if the line is not a log entry."""
    line = ANSI.sub("", line).rstrip("\n")
    if line.startswith("time="):
        kv = dict(FILE_FMT.findall(line))
        ts, msg = kv.pop("time", ""), kv.pop("msg", "").replace('\\"', '"')
        fields = "".join(f"[{k}:{v}]" for k, v in kv.items())
    else:
        m = CONSOLE.match(line)
        if not m:
            return None
        ts, fields, msg = m[1], line[m.end(1):m.end()], line[m.end():]
    try:
        # Python keeps microseconds; Go prints up to nine digits.
        return datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", ts)).timestamp(), fields, msg
    except ValueError:
        return None


class _Context:
    """One UE context at the AMF. Its SUPI may only become known later."""

    def __init__(self, cell=""):
        self.cell, self.supi, self.waiting = cell, None, []


class LogReader:
    """Feeds on free5GC log lines and returns events."""

    def __init__(self, topology: Topology):
        self.by_ip = topology.by_ip
        self.contexts: dict[str, _Context] = {}

    def feed(self, line: str) -> list[dict]:
        parsed = split_line(line)
        if parsed is None:
            return []
        ts, fields, msg = parsed
        if m := PDU.search(msg):
            return [self._event(ts, m[1], "PDU_EST", "")]
        if m := NEW_UE.search(msg):
            ran = RAN.search(fields)
            ip = ran[1].rsplit(":", 1)[0] if ran else ""
            self.contexts[m[1]] = _Context(self.by_ip.get(ip, ""))   # AMF reuses ids, so start afresh
            return []
        au, supi = AU.search(fields), SUPI.search(fields)
        ctx = self.contexts.setdefault(au[1], _Context()) if au else _Context()
        if m := SUCI.search(msg):
            ctx.supi = supi_from_suci(m[1])
        if supi:
            ctx.supi = supi[1]
        if name := next((n for text, n in RULES if text in msg), None):
            ctx.waiting.append((ts, name))
        if not ctx.supi:
            return []
        out = [self._event(t, ctx.supi, n, ctx.cell) for t, n in ctx.waiting]
        ctx.waiting = []
        return out

    @staticmethod
    def _event(ts, supi, event, cell):
        return {"ts": ts, "supi": supi, "event": event, "cell": cell, "cause": "", "source": "testbed"}


class CsvReader:
    """Feeds on lines of the testbed's telemetry CSV and returns events."""

    def __init__(self):
        self.bad = 0

    def feed(self, line: str) -> list[dict]:
        row = next(csv.reader([line]), [])
        if not row or not row[0][:4].isdigit():
            return []
        try:
            e = events.parse_row(row)
        except ValueError as err:
            self.bad += 1
            if self.bad <= 5:
                print(f"skipped a row: {err}", file=sys.stderr)
            return []
        return [e] if e else []


def reader_for(path, topology):
    """Tell the two file kinds apart by their first line."""
    with open(path, encoding="utf-8", errors="replace") as f:
        first = f.readline()
    row = next(csv.reader([first]), []) if first.strip() else []
    if len(row) in (len(events.RAW), events.SHORT_ROW) or "supi" in row:
        return CsvReader()
    return LogReader(topology)


class Output:
    """Where events go. `labels` are attack periods to label them by; with
    `labelled`, the events carry their label already."""

    def __init__(self, path, url, labels, labelled=False):
        self.url, self.labels = url, labels
        self.fields = [f for f in events.FIELDS if f != "label" or labelled or labels is not None]
        self.file = None
        if path:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            fresh = not Path(path).exists() or Path(path).stat().st_size == 0
            self.file = open(path, "a", newline="")
            self.csv = csv.DictWriter(self.file, self.fields, extrasaction="ignore")
            if fresh:
                self.csv.writeheader()

    def write(self, rows):
        if not rows:
            return
        if self.labels is not None:
            for r in rows:
                r["label"] = next((lab for s, a, b, lab in self.labels
                                   if s == r["supi"] and a <= r["ts"] <= b), NORMAL)
        if self.file:
            self.csv.writerows(rows)
            self.file.flush()
        if self.url:
            post(self.url, rows)


def post(url, rows, batch=2000) -> bool:
    """Send events to the NWDAF. Labels stay behind: they are ground truth."""
    token = os.environ.get("UETRUST_TOKEN", "")
    body = [{k: r[k] for k in ("ts", "supi", "event", "cell", "source")} for r in rows]
    try:
        for i in range(0, len(body), batch):
            httpx.post(f"{url.rstrip('/')}/telemetry/v1/events", json={"events": body[i:i + batch]},
                       headers={"Authorization": f"Bearer {token}"} if token else {},
                       timeout=30).raise_for_status()
        return True
    except httpx.HTTPStatusError as e:
        print(f"the NWDAF refused events: {e.response.text[:300]}", file=sys.stderr)
    except httpx.HTTPError as e:
        print(f"could not reach the NWDAF: {e}", file=sys.stderr)
    return False


def read_labels(path):
    with open(path, newline="") as f:
        return [(r["supi"], float(r["start"]), float(r["end"]), r["label"])
                for r in csv.DictReader(f)]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("file", help="the testbed's telemetry CSV, or a free5GC log")
    p.add_argument("--follow", action="store_true", help="wait for new lines and handle only those")
    p.add_argument("--nwdaf", help="NWDAF base URL, e.g. http://127.0.0.1:8090 (needs --follow)")
    p.add_argument("--csv", help="append events to this file")
    p.add_argument("--labels", help="attack log written by scripts/sim_*.py; adds a label column")
    a = p.parse_args()
    if a.nwdaf and not a.follow:
        p.error("the NWDAF scores events as they happen; to score a finished file, use python -m uetrust.report")
    reader = reader_for(a.file, Topology.load())
    out = Output(a.csv, a.nwdaf, read_labels(a.labels) if a.labels else None)

    with open(a.file, encoding="utf-8", errors="replace") as f:
        if not a.follow:
            rows = [e for line in f for e in reader.feed(line)]
            out.write(rows)
            print(f"{len(rows)} events")
            return
        f.seek(0, os.SEEK_END)
        partial = ""
        while True:
            rows = []
            for chunk in f:
                partial += chunk
                if partial.endswith("\n"):
                    rows += reader.feed(partial)
                    partial = ""
            out.write(rows)
            time.sleep(0.25)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
