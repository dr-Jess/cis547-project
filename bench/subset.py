#!/usr/bin/env python3
"""Pick the Juliet cases the LLM filter runs on.

Calling an LLM on all ~1400 cases (several samples each) is slow, so llm_filter.py runs on
a stratified sample instead: --per-group cases from every (CWE, flow variant) group,
chosen at random with a fixed seed, so every bug pattern is covered.

Writes bench/llm_subset.txt, one case name per line. The file is committed, so every run
and every baseline is scored on the same cases (score.py --subset, report.py).

Usage: bench/subset.py [--per-group 3] [--seed 547]
"""

import argparse
import json
import os
import random
from collections import defaultdict

from common import HERE

SUBSET = os.path.join(HERE, "llm_subset.txt")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=os.path.join(HERE, "out"))
    ap.add_argument("--per-group", type=int, default=3, help="cases per (CWE, flow)")
    ap.add_argument("--seed", type=int, default=547)
    args = ap.parse_args()

    groups = defaultdict(list)
    with open(os.path.join(args.out, "cases.jsonl")) as f:
        for info in map(json.loads, f):
            groups[(info["cwe"], info["flow"])].append(info["case"])

    rng = random.Random(args.seed)
    picked = []
    for key in sorted(groups):
        cases = sorted(groups[key])
        rng.shuffle(cases)
        picked += cases[:args.per_group]

    with open(SUBSET, "w") as f:
        f.write("".join(c + "\n" for c in sorted(picked)))
    print(f"{len(picked)} cases from {len(groups)} (CWE, flow) groups "
          f"-> {os.path.relpath(SUBSET)}")


if __name__ == "__main__":
    main()
