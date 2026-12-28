#!/usr/bin/env python3
"""Play one of the attacks, or only normal UEs, against a running NWDAF.

Everything sent is generated and marked as synthetic."""

import argparse

from simlib import run_synthetic, synthetic_options

from uetrust.schema import CLASSES, UNSEEN

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("attack", choices=[*CLASSES, *UNSEEN])
    synthetic_options(p)
    a = p.parse_args()
    if a.attack == "normal":
        a.attackers, a.normal = 0, a.normal or 5
    run_synthetic(a, None if a.attack == "normal" else a.attack)
