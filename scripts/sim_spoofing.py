#!/usr/bin/env python3
"""Simulate a second device using a subscriber's identity while its owner is attached.

By default the second device has the right key (a cloned SIM), so the two
displace each other. With --no-key it only claims the SUPI."""

from simlib import load_ue, parser, random_key, run_synthetic, run_testbed

if __name__ == "__main__":
    p = parser(__doc__)
    p.add_argument("--no-key", action="store_true", help="testbed: claim the SUPI without its key")
    a = p.parse_args()
    if a.mode == "synthetic":
        run_synthetic(a, "spoofing")
    else:
        cfg = load_ue(a)
        run_testbed(a, "spoofing", cfg, random_key if a.no_key else lambda: cfg["key"])
