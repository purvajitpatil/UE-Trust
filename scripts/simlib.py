"""Shared by sim_spoofing.py and sim_brute_force.py.

Two modes:
  synthetic  sends generated telemetry to the NWDAF; needs no 5G testbed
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

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from uetrust import synth                       # noqa: E402
from uetrust.collector import post              # noqa: E402
from uetrust.schema import WINDOW_S             # noqa: E402


def parser(doc):
    p = argparse.ArgumentParser(description=doc)
    p.add_argument("--mode", choices=["synthetic", "testbed"], default="synthetic")
    g = p.add_argument_group("synthetic mode")
    g.add_argument("--nwdaf", default="http://127.0.0.1:8090")
    g.add_argument("--supi", default="imsi-208930000009001")
    g.add_argument("--profile", choices=list(synth.PROFILES), default="phone")
    g.add_argument("--before", type=int, default=40, help="normal windows before the attack")
    g.add_argument("--windows", type=int, default=20, help="attack windows")
    g.add_argument("--delay", type=float, default=0.0, help="seconds between windows")
    g.add_argument("--seed", type=int, default=1)
    t = p.add_argument_group("testbed mode")
    t.add_argument("--nr-ue", default=os.environ.get("NR_UE", "nr-ue"), help="path to UERANSIM's nr-ue")
    t.add_argument("--ue-config", help="YAML of the UE being attacked")
    t.add_argument("--gnb", help="radio address of the gNB to attach through")
    t.add_argument("--attempts", type=int, default=20)
    t.add_argument("--hold", type=float, default=4.0, help="seconds each attempt stays up")
    t.add_argument("--interval", type=float, default=2.0, help="seconds between attempts")
    t.add_argument("--labels", default="data/labels.csv", help="where to log when the attack ran")
    return p


def run_synthetic(a, attack):
    n = a.before + a.windows
    # End now, so the dashboard shows it as recent.
    start = (int(time.time()) // WINDOW_S - n) * WINDOW_S
    df = synth.simulate_ue(a.seed, a.supi, a.profile, n, attack, start, a.before, a.windows)
    for i, row in enumerate(df.to_dict("records")):
        if i == a.before:
            print(f"{attack} starts")
        if not post(a.nwdaf, [row]):
            sys.exit(1)
        time.sleep(a.delay)
    print(f"sent {n} synthetic windows for {a.supi}")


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
