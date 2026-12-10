#!/usr/bin/env python3
"""Compile the hand-written test programs in bench/handwritten/ like build.py compiles Juliet.

Juliet's ground truth is in its function names and comments, which an LLM can read. These
programs have neither: realistic names, no comments, and the ground truth only in
bench/handwritten/labels.json:
    {"<program>": {"cwe": "CWE416", "functions": {"<function>": "bad"|"good"}, "why": ...}}
Only the labeled functions are scored: the function holding the buggy (or near-miss)
free or use.

Writes <out>/bc/hand/<program>.bc and <out>/cases.jsonl, one line per program:
    {"case", "cwe", "flow": "hand", "bc", "functions", "labels", "sources"}
so run.py, csa.py, sanitize.py, llm_filter.py and score.py work on it with --out.

Usage: bench/build_hand.py [--out bench/out-hand]
"""

import argparse
import json
import os
import subprocess
import sys

from build import CFLAGS, defined_functions
from common import HERE, ROOT

HAND = os.path.join(HERE, "handwritten")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=os.path.join(HERE, "out-hand"))
    args = ap.parse_args()

    with open(os.path.join(HAND, "labels.json")) as f:
        labels = json.load(f)
    bc_dir = os.path.join(args.out, "bc", "hand")
    os.makedirs(bc_dir, exist_ok=True)

    cases = []
    for program, spec in sorted(labels.items()):
        src = os.path.relpath(os.path.join(HAND, program + ".c"), ROOT)
        bc = os.path.join(bc_dir, program + ".bc")
        res = subprocess.run(["clang", *CFLAGS, src, "-o", bc], cwd=ROOT,
                             stderr=subprocess.PIPE, text=True)
        if res.returncode != 0:
            sys.exit(f"{program}: compile error:\n{res.stderr}")
        functions = defined_functions(bc)
        missing = set(spec["functions"]) - set(functions)
        if missing:
            sys.exit(f"{program}: labeled functions not defined: {sorted(missing)}")
        cases.append({"case": program, "cwe": spec["cwe"], "flow": "hand",
                      "bc": os.path.relpath(bc, args.out), "functions": functions,
                      "labels": spec["functions"], "sources": [src]})

    with open(os.path.join(args.out, "cases.jsonl"), "w") as f:
        for info in cases:
            f.write(json.dumps(info) + "\n")
    print(f"built {len(cases)} hand-written programs -> {os.path.relpath(args.out)}")


if __name__ == "__main__":
    main()
