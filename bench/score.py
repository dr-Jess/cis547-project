#!/usr/bin/env python3
"""Score analysis results against Juliet's function-level ground truth.

Juliet labels functions, not lines. After removing the test-case name from a function's
(possibly mangled) name, a function whose name contains "bad" (case-insensitive: bad,
badSink, helperBad, ...) is labeled bad; one containing "good" (good, goodG2B,
goodB2GSink, ...) is labeled good. Other functions (none in practice) are ignored.

    TP: bad function with at least one report     FN: bad function with no report
    FP: good function with at least one report    TN: good function with no report

With --granularity=case, the unit is the test case's bad half and good half instead: TP
if any bad function has a report, FP if any good function does. Flows 41-84 split the bug
over several bad functions (bad + badSink) and a checker reports it in one of them, so
case granularity is the fairer recall measure there.

Only reports of the case's own CWE count (a CWE-416 report in a CWE-415 case is
ignored), so the checkers are scored per bug class.

Outputs Markdown tables (per CWE, per flow variant) to stdout and, with --csv, CSV files.

Usage:
  bench/score.py default                   # results/default.jsonl, must+may reports
  bench/score.py default --must-only       # only conf=must (= -ms-report-may=0)
  bench/score.py default fi intra          # side-by-side table, then each configuration
  bench/score.py default csa --compare-only  # only the side-by-side table
"""

import argparse
import csv
import json
import os
import re
import statistics
import sys
from collections import defaultdict

from common import HERE

BUG_RE = re.compile(r"^BUG (CWE-\d+) (\S+) (\S+):(\d+) fn=(\S+) conf=(must|may)")


def label(fn, case):
    name = fn.replace(case, "").lower()
    if "bad" in name:
        return "bad"
    if "good" in name:
        return "good"
    return None


def load_cases(out_dir):
    with open(os.path.join(out_dir, "cases.jsonl")) as f:
        return {c["case"]: c for c in map(json.loads, f)}


def load_results(out_dir, config):
    path = os.path.join(out_dir, "results", config + ".jsonl")
    with open(path) as f:
        return [json.loads(l) for l in f]


class Counts:
    def __init__(self):
        self.tp = self.fp = self.tn = self.fn = 0
        self.times = []
        self.failed = 0

    def add(self, other):
        self.tp += other.tp
        self.fp += other.fp
        self.tn += other.tn
        self.fn += other.fn
        self.times += other.times
        self.failed += other.failed

    def precision(self):
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else float("nan")

    def recall(self):
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else float("nan")

    def f1(self):
        p, r = self.precision(), self.recall()
        return 2 * p * r / (p + r) if p + r and p == p and r == r else float("nan")

    def row(self):
        t = statistics.mean(self.times) if self.times else 0.0
        return [self.tp, self.fp, self.tn, self.fn, fmt(self.precision()),
                fmt(self.recall()), fmt(self.f1()), f"{t * 1000:.0f}", self.failed]


def fmt(x):
    return "-" if x != x else f"{x:.3f}"


HEADER = ["TP", "FP", "TN", "FN", "Precision", "Recall", "F1", "ms/case", "failed"]


def score(cases, results, must_only, granularity="function"):
    """Counts per (cwe, flow)."""
    table = defaultdict(Counts)
    for rec in results:
        info = cases[rec["case"]]
        c = Counts()
        c.times.append(rec["time"])
        if rec["status"] != "ok":
            c.failed += 1
        cwe = "CWE-" + info["cwe"][3:]
        flagged = set()
        for line in rec["reports"]:
            m = BUG_RE.match(line)
            if not m or m.group(1) != cwe:
                continue
            if must_only and m.group(6) != "must":
                continue
            flagged.add(m.group(5))
        units = defaultdict(list)  # label -> [flagged?] per unit
        for fn in info["functions"]:
            lab = label(fn, info["case"])
            if lab:
                units[lab].append(fn in flagged)
        if granularity == "case":
            units = {lab: [any(v)] for lab, v in units.items()}
        for hit in units.get("bad", []):
            if hit:
                c.tp += 1
            else:
                c.fn += 1
        for hit in units.get("good", []):
            if hit:
                c.fp += 1
            else:
                c.tn += 1
        table[(info["cwe"], info["flow"])].add(c)
    return table


def markdown(title, first, rows):
    """A Markdown table padded so its columns also line up in a terminal: the first
    column left-aligned, the numbers right-aligned."""
    cells = [[first] + HEADER] + [[str(x) for x in [name] + c.row()] for name, c in rows]
    widths = [max(len(r[i]) for r in cells) for i in range(len(cells[0]))]

    def line(row):
        return "| " + " | ".join(c.ljust(w) if i == 0 else c.rjust(w)
                                 for i, (c, w) in enumerate(zip(row, widths))) + " |"

    rule = "|" + "|".join(":" + "-" * (w + 1) if i == 0 else "-" * (w + 1) + ":"
                          for i, w in enumerate(widths)) + "|"
    out = [f"### {title}", "", line(cells[0]), rule] + [line(r) for r in cells[1:]]
    return "\n".join(out) + "\n"


def by(table, key):
    agg = defaultdict(Counts)
    for k, c in table.items():
        agg[key(k)].add(c)
    return agg


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("configs", nargs="+")
    ap.add_argument("--out", default=os.path.join(HERE, "out"))
    ap.add_argument("--must-only", action="store_true", help="ignore conf=may reports")
    ap.add_argument("--csv", help="directory to write CSV tables to")
    ap.add_argument("--granularity", choices=["function", "case"], default="function")
    ap.add_argument("--no-flows", action="store_true", help="skip the per-flow table")
    ap.add_argument("--compare-only", action="store_true",
                    help="with several configs, print only the side-by-side table")
    args = ap.parse_args()

    cases = load_cases(args.out)
    tables = {cfg: score(cases, load_results(args.out, cfg), args.must_only, args.granularity)
              for cfg in args.configs}
    suffix = (" (must only)" if args.must_only else "") + (
        ", per case" if args.granularity == "case" else "")

    if len(args.configs) > 1:
        rows = []
        for cfg, table in tables.items():
            per_cwe = sorted(by(table, lambda k: k[0]).items())
            total = Counts()
            for cwe, c in per_cwe:
                rows.append((f"{cfg} / {cwe}", c))
                total.add(c)
            if len(per_cwe) > 1:
                rows.append((f"{cfg} / all", total))
        print(markdown("Configurations" + suffix, "config / CWE", rows))
        if args.compare_only:
            return
    for cfg, table in tables.items():
        per_cwe = sorted(by(table, lambda k: k[0]).items())
        total = Counts()
        for _, c in per_cwe:
            total.add(c)
        print(markdown(f"{cfg}: per CWE{suffix}", "CWE", per_cwe + [("all", total)]))
        if not args.no_flows:
            per_flow = sorted(by(table, lambda k: f"{k[0]} {k[1]}").items())
            print(markdown(f"{cfg}: per flow variant{suffix}", "CWE flow", per_flow))
        if args.csv:
            os.makedirs(args.csv, exist_ok=True)
            with open(os.path.join(args.csv, f"{cfg}{'_must' if args.must_only else ''}"
                                   f"{'_case' if args.granularity == 'case' else ''}.csv"),
                      "w", newline="") as f:
                w = csv.writer(f)
                w.writerow(["cwe", "flow"] + HEADER)
                for (cwe, flow), c in sorted(table.items()):
                    w.writerow([cwe, flow] + c.row())
    return 0


if __name__ == "__main__":
    sys.exit(main())
