"""Builds telemetry windows from a free5GC + UERANSIM testbed.

Signalling counters come from the free5GC log (AMF and SMF, console or file
format). Traffic counters come from the C++ exporter. The message texts match
free5GC v3.4.3 source; `RULES` is the only place to change for another release.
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

from .features import HISTORY
from .schema import CONTROL, COUNTERS, NORMAL, USER, WINDOW_S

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
    ("MobileIdentity5GS: ", "reg_requests"),
    ("Send Registration Accept", "reg_accepts"),
    ("Send Registration Reject", "reg_rejects"),
    ("Send Authentication Request", "auth_requests"),
    ("Authentication Failure 5GMM Cause: Synch Failure", "auth_sync_failures"),
    ("Authentication Failure Cause: Mac Failure", "auth_mac_failures"),
    ("HRES* Validation Failure", "auth_res_failures"),
    ("Nausf_UEAU Authenticate Request Error[Problem Detail", "auth_resync_rejects"),
    ("Send Authentication Reject", "auth_rejects"),
    ("Handle Deregistration Request(UE Originating)", "deregistrations"),
    ("Implicit Deregistration - RanUeNgapID", "implicit_deregs"),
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

    def __init__(self, gnb=None):
        self.gnb, self.supi, self.suci = gnb, None, None

    @property
    def owner(self):
        return self.supi or self.suci


class Windower:
    """Feeds on log lines and yields one row per SUPI per window."""

    def __init__(self, window_s=WINDOW_S):
        self.window_s = window_s
        self.contexts: dict[str, _Context] = {}
        self.events: list[tuple[_Context | str, str]] = []
        self.idle: dict[str, int] = {}   # SUPI -> windows since last activity
        self.end: float | None = None
        self.traffic: dict[str, dict] = {}

    def feed(self, line: str) -> list[dict]:
        parsed = split_line(line)
        if parsed is None:
            return []
        ts, fields, msg = parsed
        rows = self.advance(ts)
        self._event(fields, msg)
        return rows

    def advance(self, now: float) -> list[dict]:
        """Close every window that ended at or before `now`."""
        if self.end is None:
            self.end = (now // self.window_s + 1) * self.window_s
        rows = []
        while now >= self.end:
            if not self.events and not self.idle and not self.traffic:
                self.end = (now // self.window_s + 1) * self.window_s
                break
            rows += self._flush()
            self.end += self.window_s
        return rows

    def _event(self, fields, msg):
        if m := PDU.search(msg):
            self.events.append((m[1], "pdu_requests"))
            return
        if m := NEW_UE.search(msg):
            ran = RAN.search(fields)
            ctx = _Context(ran[1].rsplit(":", 1)[0] if ran else None)
            self.contexts[m[1]] = ctx    # AMF reuses ids, so always start afresh
            self.events.append((ctx, "contexts_opened"))
            return
        name = next((n for text, n in RULES if text in msg), None)
        au, supi = AU.search(fields), SUPI.search(fields)
        ctx = self.contexts.setdefault(au[1], _Context()) if au else None
        if ctx is not None:
            if m := SUCI.search(msg):
                ctx.suci = supi_from_suci(m[1])
            if supi:
                ctx.supi = supi[1]
        if name and (ctx is not None or supi):
            self.events.append((ctx if ctx is not None else supi[1], name))

    def _flush(self) -> list[dict]:
        rows: dict[str, dict] = {}
        gnbs: dict[str, set] = {}

        def row(supi):
            return rows.setdefault(supi, dict.fromkeys(COUNTERS, 0))

        for who, name in self.events:
            supi = who if isinstance(who, str) else who.owner
            if supi is None:
                continue
            row(supi)[name] += 1
            if isinstance(who, _Context) and who.gnb:
                gnbs.setdefault(supi, set()).add(who.gnb)
        for supi, c in self.traffic.items():
            row(supi).update({k: int(c.get(k, 0)) for k in USER})
        for supi, s in gnbs.items():
            rows[supi]["gnb_count"] = len(s)
        active = {s for s, r in rows.items() if any(r.values())}
        # Quiet UEs still get rows for a while, so their trust can recover.
        self.idle = {s: n + 1 for s, n in self.idle.items() if n < HISTORY and s not in active}
        self.idle.update(dict.fromkeys(active, 0))
        for supi in self.idle:
            row(supi)
        self.events, self.traffic = [], {}
        return [{"ts": int(self.end), "supi": s, **rows[s], "source": "testbed"}
                for s in sorted(rows) if s in self.idle]


SAMPLE = re.compile(
    r'^uetrust_ue_(bytes|packets)_total\{([^}]*)\} (\S+)$', re.M)
LABEL = re.compile(r'(\w+)="([^"]*)"')


class Traffic:
    """Turns the exporter's running totals into per-window differences."""

    def __init__(self, url):
        self.url, self.last = url, {}

    def poll(self) -> dict[str, dict]:
        totals: dict[tuple, float] = {}
        for unit, labels, value in SAMPLE.findall(httpx.get(self.url, timeout=3).text):
            kv = dict(LABEL.findall(labels))
            key = (kv["supi"], ("ul_" if kv["direction"] == "uplink" else "dl_") + unit)
            totals[key] = totals.get(key, 0) + float(value)
        out: dict[str, dict] = {}
        for (supi, name), v in totals.items():
            prev = self.last.get((supi, name))
            # First sight gives no rate; a drop means the interface was recreated.
            delta = 0 if prev is None else v - prev if v >= prev else v
            out.setdefault(supi, {})[name] = delta
        self.last = totals
        return out


class Output:
    def __init__(self, path, url, labels):
        self.url, self.labels = url, labels
        self.fields = ["ts", "supi", *COUNTERS, "source"] + (["label"] if labels is not None else [])
        self.file = None
        if path:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            fresh = not Path(path).exists() or Path(path).stat().st_size == 0
            self.file = open(path, "a", newline="")
            self.csv = csv.DictWriter(self.file, self.fields)
            if fresh:
                self.csv.writeheader()

    def write(self, rows):
        if not rows:
            return
        if self.labels is not None:
            for r in rows:
                r["label"] = next((lab for s, a, b, lab in self.labels
                                   if s == r["supi"] and a < r["ts"] and r["ts"] - WINDOW_S < b), NORMAL)
        if self.file:
            self.csv.writerows(rows)
            self.file.flush()
        if self.url:
            post(self.url, rows)


def post(url, rows) -> bool:
    """Send windows to the NWDAF. Labels stay behind: they are ground truth."""
    token = os.environ.get("UETRUST_TOKEN", "")
    body = [{k: r[k] for k in ("ts", "supi", *COUNTERS, "source")} for r in rows]
    try:
        r = httpx.post(f"{url.rstrip('/')}/telemetry/v1/windows", json={"windows": body},
                       headers={"Authorization": f"Bearer {token}"} if token else {}, timeout=30)
        r.raise_for_status()
        return True
    except httpx.HTTPError as e:
        print(f"could not reach the NWDAF, keeping the CSV only: {e}", file=sys.stderr)
        return False


def read_labels(path):
    with open(path, newline="") as f:
        return [(r["supi"], float(r["start"]), float(r["end"]), r["label"])
                for r in csv.DictReader(f)]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("log", help="free5GC log file")
    p.add_argument("--follow", action="store_true", help="keep reading as the log grows")
    p.add_argument("--exporter", help="C++ exporter URL, e.g. http://127.0.0.1:9464/metrics")
    p.add_argument("--nwdaf", help="NWDAF base URL, e.g. http://127.0.0.1:8090")
    p.add_argument("--csv", help="append windows to this file")
    p.add_argument("--labels", help="attack log written by scripts/sim_*.py; adds a label column")
    a = p.parse_args()
    if a.exporter and not a.follow:
        p.error("--exporter needs --follow: traffic counters exist only in real time")
    w = Windower()
    out = Output(a.csv, a.nwdaf, read_labels(a.labels) if a.labels else None)
    n = 0

    with open(a.log, encoding="utf-8", errors="replace") as f:
        if not a.follow:
            for line in f:
                rows = w.feed(line)
                n += len(rows)
                out.write(rows)
            if w.end is not None:
                rows = w.advance(w.end)
                n += len(rows)
                out.write(rows)
            print(f"{n} windows")
            return
        f.seek(0, os.SEEK_END)
        traffic, partial = Traffic(a.exporter) if a.exporter else None, ""
        w.advance(time.time())
        while True:
            for chunk in f:
                partial += chunk
                if partial.endswith("\n"):
                    out.write(w.feed(partial))
                    partial = ""
            if time.time() >= w.end + 1:      # one second of grace for late lines
                if traffic:
                    try:
                        w.traffic = traffic.poll()
                    except (httpx.HTTPError, KeyError) as e:
                        print(f"exporter unavailable, traffic recorded as zero: {e}", file=sys.stderr)
                out.write(w.advance(w.end))
            time.sleep(0.2)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
