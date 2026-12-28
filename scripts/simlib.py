"""Shared by the scripts that simulate attacks.

Two modes:
  synthetic  sends generated events to the NWDAF in real time; needs no testbed
  testbed    drives UERANSIM's nr-ue against your own free5GC core
"""

import argparse
import csv
import ipaddress
import os
import secrets
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pandas as pd
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from uetrust import synth                       # noqa: E402
from uetrust.collector import Output, post      # noqa: E402


def synthetic_options(p):
    p.add_argument("--nwdaf", default="http://127.0.0.1:8090")
    p.add_argument("--supi", default="imsi-208930000009001", help="first UE under attack")
    p.add_argument("--attackers", type=int, default=1, help="UEs under attack")
    p.add_argument("--normal", type=int, default=0, help="further UEs that behave normally")
    p.add_argument("--profile", choices=list(synth.PROFILES), default="stationary")
    p.add_argument("--before", type=float, default=10, help="normal seconds before the attack")
    p.add_argument("--seconds", type=float, default=60, help="length of the attack")
    p.add_argument("--after", type=float, default=0, help="normal seconds after it")
    p.add_argument("--csv", help="also append the events, with labels, to this file")
    p.add_argument("--seed", type=int, default=1)


def parser(doc):
    p = argparse.ArgumentParser(description=doc)
    p.add_argument("--mode", choices=["synthetic", "testbed"], default="synthetic")
    synthetic_options(p.add_argument_group("synthetic mode"))
    t = p.add_argument_group("testbed mode")
    t.add_argument("--nr-ue", default=os.environ.get("NR_UE", "nr-ue"), help="path to UERANSIM's nr-ue")
    t.add_argument("--ue-config", help="YAML of the UE being attacked")
    t.add_argument("--gnb", help="radio address of the gNB to attach through")
    t.add_argument("--attempts", type=int, default=20)
    t.add_argument("--hold", type=float, default=4.0, help="seconds each attempt stays up")
    t.add_argument("--interval", type=float, default=2.0, help="seconds between attempts")
    t.add_argument("--labels", default="data/labels.csv", help="where to log when the attack ran")
    return p


PAST = 120      # seconds of ordinary history sent first, so features have context


def run_synthetic(a, attack):
    """Play generated events against the clock. `attack` may be None."""
    now, seconds = time.time(), PAST + a.before + a.seconds + a.after
    first = int(a.supi.removeprefix("imsi-"))
    parts = []
    for i in range(a.attackers + a.normal):
        under = attack if i < a.attackers else None
        profile = a.profile if under else list(synth.PROFILES)[i % 3]
        parts.append(synth.simulate_ue([a.seed, i], f"imsi-{first + i}", profile, seconds, under,
                                       now - PAST, PAST + a.before, a.seconds))
    rows = pd.concat(parts).sort_values("ts", kind="stable").to_dict("records")
    out, sent, told = Output(a.csv, None, None, labelled=True), 0, False
    while sent < len(rows):
        due = sent
        while due < len(rows) and rows[due]["ts"] <= time.time():
            due += 1
        if due > sent:
            if not post(a.nwdaf, rows[sent:due]):
                sys.exit(1)
            out.write(rows[sent:due])
            sent = due
        if attack and not told and time.time() >= now + a.before:
            print(f"{attack} starts", flush=True)
            told = True
        time.sleep(0.2)
    print(f"sent {len(rows)} synthetic events for {len(parts)} UEs")


def load_ue(a):
    if not a.ue_config:
        sys.exit("--ue-config is required in testbed mode")
    cfg = yaml.safe_load(Path(a.ue_config).read_text())
    if a.gnb:
        cfg["gnbSearchList"] = [a.gnb]
    for host in cfg["gnbSearchList"]:
        try:
            ok = ipaddress.ip_address(host).is_private   # includes loopback
        except ValueError:
            ok = False
        if not ok:
            sys.exit(f"refusing gNB {host}: only private or loopback testbed addresses are allowed")
    return cfg


def random_key():
    return secrets.token_hex(16)


def run_testbed(a, label, cfg, next_key):
    """Attach `attempts` times. `next_key()` gives the key for each attempt."""
    began, supi = time.time(), str(cfg["supi"])
    try:
        for i in range(a.attempts):
            with tempfile.NamedTemporaryFile("w", suffix=".yaml") as f:
                yaml.safe_dump({**cfg, "key": next_key()}, f)
                f.flush()
                # -l: no CLI socket, so two UEs can share a SUPI on one host.
                # -r: leave the host's routes alone.
                ue = subprocess.Popen([a.nr_ue, "-c", f.name, "-l", "-r"])
                try:
                    time.sleep(a.hold)
                finally:
                    ue.send_signal(signal.SIGINT)
                    try:
                        ue.wait(5)
                    except subprocess.TimeoutExpired:
                        ue.kill()
                        ue.wait()
            print(f"attempt {i + 1}/{a.attempts} for {supi}")
            time.sleep(a.interval)
    finally:
        path = Path(a.labels)
        path.parent.mkdir(parents=True, exist_ok=True)
        fresh = not path.exists()
        with path.open("a", newline="") as f:
            w = csv.writer(f)
            if fresh:
                w.writerow(["supi", "start", "end", "label"])
            w.writerow([supi, began, time.time(), label])
        print(f"logged the attack period in {path}")
