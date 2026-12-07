#!/usr/bin/env python3
"""Compile Juliet test cases to LLVM bitcode, one linked module per test case.

A test case is all source files that share a base name and flow variant:
    CWE416_..._char_01.c                       single file
    CWE416_..._char_54a.c ... _54e.c           multi-file (flows 51-54, 6x)
    CWE122_..._81_bad.cpp, _81_goodG2B.cpp     C++ class variants (flows 81-84)

Each file is compiled with clang -g -O0 -Xclang -disable-O0-optnone -emit-llvm and the
parts are merged with llvm-link into <out>/bc/<CWE>/<case>.bc. Juliet's io.c is *not*
linked in: the analysis models its print helpers by name. Windows-only files and files
that fail to compile are skipped and logged to <out>/build_skipped.txt.

The script also writes <out>/cases.jsonl with one line per case:
    {"case", "cwe", "flow", "bc", "functions": [defined function names]}
which score.py uses as the list of functions to label good/bad.

Usage: bench/build.py [--cwe 415 416 122] [--flows 01 02 ...] [-j N] [--limit N]
"""

import argparse
import json
import os
import re
import subprocess
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

from common import tool

HERE = os.path.dirname(os.path.abspath(__file__))
JULIET = os.path.join(HERE, "juliet")
CASE_RE = re.compile(r"^(CWE(\d+)_.+?_(\d\d))([a-z]|_bad|_good\w*)?\.(c|cpp)$")

CFLAGS = ["-g", "-O0", "-Xclang", "-disable-O0-optnone", "-fno-discard-value-names",
          "-emit-llvm", "-c", "-w"]


def find_cases(cwes, flows):
    """Group Juliet source files into test cases: {case: [paths]}."""
    cases = defaultdict(list)
    tc = os.path.join(JULIET, "testcases")
    for root, _, names in os.walk(tc):
        for n in names:
            m = CASE_RE.match(n)
            if not m:
                continue
            case, cwe, flow = m.group(1), m.group(2), m.group(3)
            if cwes and cwe not in cwes:
                continue
            if flows and flow not in flows:
                continue
            cases[case].append(os.path.join(root, n))
    return {k: sorted(v) for k, v in sorted(cases.items())}


def is_windows_only(path):
    """Juliet marks Windows-API test cases with w32 in the name."""
    return "w32" in os.path.basename(path)


def defined_functions(bc):
    dis = subprocess.run([tool("llvm-dis"), "-o", "-", bc], stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, text=True).stdout
    return sorted(set(re.findall(r'^define [^@]*@"?([^"(]+)"?\(', dis, re.M)))


def build_case(case, files, out_dir):
    cwe = "CWE" + CASE_RE.match(os.path.basename(files[0])).group(2)
    flow = CASE_RE.match(os.path.basename(files[0])).group(3)
    case_dir = os.path.join(out_dir, "bc", cwe)
    os.makedirs(case_dir, exist_ok=True)
    bc = os.path.join(case_dir, case + ".bc")
    support = os.path.join(JULIET, "testcasesupport")

    if any(is_windows_only(f) for f in files):
        return None, f"{case}: windows-only"

    parts = []
    for i, src in enumerate(files):
        cc = "clang++" if src.endswith(".cpp") else "clang"
        obj = os.path.join(case_dir, f"{case}.part{i}.bc")
        res = subprocess.run([cc, *CFLAGS, "-I", support, src, "-o", obj],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if res.returncode != 0:
            for p in parts:
                os.remove(p)
            first = res.stderr.strip().splitlines()[0] if res.stderr.strip() else "?"
            return None, f"{case}: compile error in {os.path.basename(src)}: {first}"
        parts.append(obj)
    res = subprocess.run([tool("llvm-link"), *parts, "-o", bc], stderr=subprocess.PIPE, text=True)
    for p in parts:
        os.remove(p)
    if res.returncode != 0:
        return None, f"{case}: link error: {res.stderr.strip()[:200]}"
    return {"case": case, "cwe": cwe, "flow": flow, "bc": os.path.relpath(bc, out_dir),
            "functions": defined_functions(bc)}, None


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--cwe", nargs="*", default=["415", "416", "122"])
    ap.add_argument("--flows", nargs="*", default=None, help="e.g. 01 02 (default: all)")
    ap.add_argument("--out", default=os.path.join(HERE, "out"))
    ap.add_argument("-j", "--jobs", type=int, default=os.cpu_count())
    ap.add_argument("--limit", type=int, default=0, help="build at most N cases (debug)")
    args = ap.parse_args()

    if not os.path.isdir(os.path.join(JULIET, "testcases")):
        sys.exit("Juliet not found: run bench/fetch_juliet.sh first")

    cases = find_cases(set(args.cwe), set(args.flows) if args.flows else None)
    if args.limit:
        cases = dict(list(cases.items())[: args.limit])
    os.makedirs(args.out, exist_ok=True)

    built, skipped = [], []
    with ThreadPoolExecutor(args.jobs) as ex:
        futures = [ex.submit(build_case, c, f, args.out) for c, f in cases.items()]
        for i, fut in enumerate(futures, 1):
            info, err = fut.result()
            (built.append(info) if info else skipped.append(err))
            if i % 200 == 0:
                print(f"  {i}/{len(futures)}", file=sys.stderr)

    with open(os.path.join(args.out, "cases.jsonl"), "w") as f:
        for info in built:
            f.write(json.dumps(info) + "\n")
    with open(os.path.join(args.out, "build_skipped.txt"), "w") as f:
        f.write("\n".join(skipped) + ("\n" if skipped else ""))
    print(f"built {len(built)} cases, skipped {len(skipped)} "
          f"(see {os.path.relpath(os.path.join(args.out, 'build_skipped.txt'))})")


if __name__ == "__main__":
    main()
