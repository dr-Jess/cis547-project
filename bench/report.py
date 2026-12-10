#!/usr/bin/env python3
"""Print every score we have: our pass at each strictness (strict, standard, cautious), the
LLM-checked cautious run (cautious-llm), and the Clang Static Analyzer baselines, on Juliet
and on the hand-written programs.

This only reads results/*.jsonl; it never runs the pass, the baselines or the LLM. Runs
that are missing are left out, with a note.

  1. Juliet, all cases: strict, standard, cautious and the baselines.
  2. Juliet, the cases of bench/llm_subset.txt (subset.py): the same plus <llm run>. The
     LLM filter only ran on these cases (see llm_filter.py), so this is the fair comparison.
     The prompt was written before any case was scored and never changed.
  3. The hand-written programs (bench/out-hand/, see build_hand.py).
  4. Ablation (--ablations): each of strict, standard and cautious next to the same run
     with a field-insensitive points-to analysis (-ms-pta=fi), on all of Juliet and on the
     hand-written programs. Programs p17-p20 are written to exercise it: two pointer
     fields of one struct, one freed and the other used or freed.

Under each LLM row: how many cases had warnings to ask about, and how many of those got
all, some or none of their replies in the right format. A case with no well-formed reply
keeps all its reports (as if not filtered). If the LLM results were made from an older
cautious run than the current one (a report they keep is not in the cautious results any
more), the report says so: re-run llm_filter.py.

Scores are per case (score.py --granularity=case).

Usage: bench/report.py [--baselines csa csa-newdelete] [--must-only]
"""

import argparse
import os

from common import HERE
from subset import SUBSET
from score import (Counts, by, load_cases, load_results, load_subset, markdown,
                   results_path, score)

STATIC = ["strict", "standard", "cautious"]
CAUTIOUS = "cautious"
LLM_RUN = "cautious-llm"   # filters CAUTIOUS


def load(out_dir, config):
    """{case: record} of a run (or of a view such as strict), or None if it was not run."""
    if not os.path.exists(results_path(out_dir, config)):
        return None
    return {r["case"]: r for r in load_results(out_dir, config)}


def rows(name, table):
    per_cwe = sorted(by(table, lambda k: k[0]).items())
    total = Counts()
    out = []
    for cwe, c in per_cwe:
        out.append((f"{name} / {cwe}", c))
        total.add(c)
    if len(per_cwe) > 1:
        out.append((f"{name} / all", total))
    return out


def llm_notes(llm, cautious, only):
    """Lines about the LLM replies (and staleness) for the cases in `only`."""
    asked = [llm[c] for c in only if llm[c].get("llm", {}).get("sites")]
    valid = [r["llm"].get("valid_samples", 0) for r in asked]
    samples = max(valid, default=0)  # samples per case, as far as the results show
    none = sum(v == 0 for v in valid)
    full = sum(v == samples for v in valid) if samples else 0
    notes = [f"{LLM_RUN}: {len(asked)} of {len(only)} cases had conf=may warnings to ask "
             f"about; in {full} all {samples} replies followed the format, in "
             f"{len(asked) - full - none} only some, in {none} none (reports kept "
             f"unfiltered)." if samples else
             f"{LLM_RUN}: {len(asked)} of {len(only)} cases had conf=may warnings to ask "
             f"about; no reply followed the format."]
    stale = [c for c in only if cautious and c in cautious
             and not set(llm[c]["reports"]) <= set(cautious[c]["reports"])]
    if stale:
        notes.append(f"WARNING: {len(stale)} cases were filtered from an older {CAUTIOUS} "
                     f"run (e.g. {stale[0]}): re-run bench/llm_filter.py.")
    return notes, len(asked) > 0 and none < len(asked)


def section(title, out_dir, cases, configs, only, must_only):
    """One comparison table over the cases in `only` (all cases if None)."""
    scope = set(cases) if only is None else only
    table_rows, notes = [], []
    cautious = load(out_dir, CAUTIOUS)
    for cfg in configs:
        results = load(out_dir, cfg)
        if results is None:
            notes.append(f"{cfg}: no results (not run).")
            continue
        missing = scope - set(results)
        if missing:
            notes.append(f"{cfg}: left out, no results for {len(missing)} of these cases.")
            continue
        if cfg == LLM_RUN:
            llm_lines, usable = llm_notes(results, cautious, scope)
            notes += llm_lines
            if not usable:
                notes.append(f"{cfg}: left out, no well-formed LLM reply in these cases.")
                continue
        table = score(cases, [results[c] for c in sorted(scope)], must_only, "case")
        table_rows += rows(cfg, table)
    if not table_rows:
        return
    suffix = " (must only)" if must_only else ""
    print(markdown(f"{title}: {len(scope)} cases, scored per case{suffix}", "run / CWE",
                   table_rows))
    for n in notes:
        print(f"- {n}")
    if notes:
        print()


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=os.path.join(HERE, "out"))
    ap.add_argument("--hand", default=os.path.join(HERE, "out-hand"))
    ap.add_argument("--runs", nargs="+", default=STATIC,
                    help="our runs to show (the LLM run filters cautious)")
    ap.add_argument("--baselines", nargs="*", default=["csa", "csa-newdelete"])
    ap.add_argument("--ablations", nargs="*", default=["standard-fi", "cautious-fi"],
                    help="ablation runs, named <run>-fi (strict-fi follows standard-fi)")
    ap.add_argument("--must-only", action="store_true", help="ignore conf=may reports")
    args = ap.parse_args()

    print("## Juliet\n")
    cases = load_cases(args.out)
    section("All cases", args.out, cases, args.runs + args.baselines, None, args.must_only)

    llm = load(args.out, LLM_RUN)
    if llm is None:
        print(f"- {LLM_RUN}: no results: run bench/llm_filter.py on the host.\n")
    else:
        only = load_subset(SUBSET) & set(cases)
        section(f"LLM subset ({os.path.basename(SUBSET)})", args.out, cases,
                args.runs + [LLM_RUN] + args.baselines, only, args.must_only)

    print("## Hand-written programs\n")
    hand_cases = None
    if os.path.exists(os.path.join(args.hand, "cases.jsonl")):
        hand_cases = load_cases(args.hand)
        hand_baselines = [b for b in args.baselines if load(args.hand, b) is not None]
        section("bench/handwritten", args.hand, hand_cases,
                args.runs + [LLM_RUN] + hand_baselines, None, args.must_only)
    else:
        print("- not built: run `make bench-hand` in the container.\n")

    if not args.ablations:
        return
    # Each run next to its field-insensitive twin: strict, strict-fi, standard, ...
    runs = []
    for run in STATIC:
        runs.append(run)
        twin = "standard-fi" if run == "strict" else run + "-fi"
        if twin in args.ablations:
            runs.append(run + "-fi")
    print("## Ablation: field-insensitive points-to (-ms-pta=fi)\n")
    section("Juliet, all cases", args.out, cases, runs, None, args.must_only)
    if hand_cases is not None:
        section("bench/handwritten", args.hand, hand_cases, runs, None, args.must_only)


if __name__ == "__main__":
    main()
