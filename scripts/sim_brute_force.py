#!/usr/bin/env python3
"""Simulate repeated authentication with wrong keys against one subscriber.

A 128-bit key cannot be guessed this way. The point is the behaviour it leaves
in the core's signalling."""

from simlib import load_ue, parser, random_key, run_synthetic, run_testbed

if __name__ == "__main__":
    a = parser(__doc__).parse_args()
    if a.mode == "synthetic":
        run_synthetic(a, "brute_force")
    else:
        run_testbed(a, "brute_force", load_ue(a), random_key)
