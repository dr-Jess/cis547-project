#!/usr/bin/env python3
"""Run the Clang Static Analyzer (CSA) on every built Juliet case, as a baseline.

Each source file of a case is analysed on its own (CSA does not look across translation
units) with

    clang --analyze -Xclang -analyzer-checker=<extra checkers> --analyzer-output plist

CSA runs its default checkers too; only warnings from the checkers in --checkers are kept.
Warnings are converted to the BUG lines that bench/run.py produces, so bench/score.py
scores both tools the same way:

    BUG <CWE> <checker> <file>:<line> fn=<function> conf=must

The CWE comes from the warning text (see CWE_OF). The function is the one whose body
contains the warning line, according to the debug info of the case's bitcode, so names
match the (mangled) names score.py uses. Results go to <out>/results/<config>.jsonl.

Usage:
  bench/csa.py                                         # config "csa"
  bench/csa.py --config csa-nd --checkers unix.Malloc cplusplus.NewDelete \\
      alpha.security.ArrayBoundV2
"""

import argparse
import bisect
import json
import os
import plistlib
import re
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

from build import JULIET, find_cases
from common import HERE, tool

DEFAULT_CHECKERS = ["unix.Malloc", "alpha.security.ArrayBoundV2"]

# Warning text -> CWE. Warnings that match none of these (leaks, mismatched
# deallocators, freeing stack memory, ...) are dropped.
CWE_OF = [
    (re.compile(r"free released memory|release.*released memory|delete released memory"),
     "CWE-415"),
    (re.compile(r"after it is (freed|released)|use of .*released"), "CWE-416"),
    (re.compile(r"[Oo]ut of bound"), "CWE-122"),
]


def cwe_of(description):
    for pattern, cwe in CWE_OF:
        if pattern.search(description):
            return cwe
    return None


def function_lines(bc):
    """{file basename: (sorted start lines, function names)} from the bitcode's debug info."""
    dis = subprocess.run([tool("llvm-dis"), "-o", "-", bc], stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, text=True).stdout
    files = dict(re.findall(r'^!(\d+) = !DIFile\(filename: "([^"]+)"', dis, re.M))
    subprograms = {sp: (f, int(line)) for sp, f, line in re.findall(
        r"^!(\d+) = distinct !DISubprogram\(.*?file: !(\d+), line: (\d+)", dis, re.M)}
    by_file = defaultdict(list)
    for name, sp in re.findall(r'^define [^@]*@"?([^"(]+)"?\(.*!dbg !(\d+)', dis, re.M):
        if sp in subprograms:
            f, line = subprograms[sp]
            by_file[os.path.basename(files.get(f, ""))].append((line, name))
    return {f: ([l for l, _ in sorted(v)], [n for _, n in sorted(v)])
            for f, v in by_file.items()}


def enclosing_function(index, path, line):
    lines, names = index.get(os.path.basename(path), ([], []))
    i = bisect.bisect_right(lines, line) - 1
    return names[i] if i >= 0 else "?"


def analyze_file(src, checkers, plist):
    lang = "c++" if src.endswith(".cpp") else "c"
    cmd = [tool("clang"), "-x", lang, "--analyze", "-w",
           "-I", os.path.join(JULIET, "testcasesupport"),
           "-Xclang", "-analyzer-checker=" + ",".join(checkers),
           "--analyzer-output", "plist", "-o", plist, src]
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if res.returncode != 0 or not os.path.exists(plist):
        return None, res.stderr[-2000:]
    with open(plist, "rb") as f:
        return plistlib.load(f), ""


def run_case(info, sources, out_dir, checkers):
    index = function_lines(os.path.join(out_dir, info["bc"]))
    reports, status, err = [], "ok", ""
    start = time.perf_counter()
    with tempfile.TemporaryDirectory() as tmp:
        for i, src in enumerate(sources):
            plist, stderr = analyze_file(src, checkers, os.path.join(tmp, f"{i}.plist"))
            if plist is None:
                status, err = "crash", stderr
                continue
            files = plist.get("files", [])
            for d in plist.get("diagnostics", []):
                if d.get("check_name") not in checkers:
                    continue
                cwe = cwe_of(d.get("description", ""))
                if not cwe:
                    continue
                loc = d["location"]
                path = files[loc["file"]] if loc["file"] < len(files) else src
                fn = enclosing_function(index, path, loc["line"])
                reports.append(f"BUG {cwe} {d['check_name']} "
                               f"{os.path.relpath(path)}:{loc['line']} fn={fn} conf=must")
    rec = {"case": info["case"], "cwe": info["cwe"], "flow": info["flow"], "status": status,
           "time": round(time.perf_counter() - start, 4), "reports": sorted(set(reports))}
    if err:
        rec["stderr"] = err
    return rec


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", default="csa")
    ap.add_argument("--checkers", nargs="+", default=DEFAULT_CHECKERS,
                    help="checkers to enable and keep warnings from")
    ap.add_argument("--out", default=os.path.join(HERE, "out"))
    ap.add_argument("--cwe", nargs="*", default=None, help="only these CWEs, e.g. 415 416")
    ap.add_argument("-j", "--jobs", type=int, default=os.cpu_count())
    args = ap.parse_args()

    with open(os.path.join(args.out, "cases.jsonl")) as f:
        cases = [json.loads(l) for l in f]
    if args.cwe:
        cases = [c for c in cases if c["cwe"] in {"CWE" + w for w in args.cwe}]
    sources = find_cases({c["cwe"][3:] for c in cases if "sources" not in c}, None)
    sources.update({c["case"]: c["sources"] for c in cases if "sources" in c})
    missing = [c["case"] for c in cases if c["case"] not in sources]
    if missing:
        sys.exit(f"sources not found for {len(missing)} cases, e.g. {missing[0]}")

    os.makedirs(os.path.join(args.out, "results"), exist_ok=True)
    path = os.path.join(args.out, "results", args.config + ".jsonl")
    counts = defaultdict(int)
    with ThreadPoolExecutor(args.jobs) as ex, open(path + ".tmp", "w") as f:
        futures = [ex.submit(run_case, c, sources[c["case"]], args.out, args.checkers)
                   for c in cases]
        for fut in futures:
            rec = fut.result()
            counts[rec["status"]] += 1
            f.write(json.dumps(rec) + "\n")
    # Only a complete run replaces the results (make uses the file to skip re-runs).
    os.replace(path + ".tmp", path)
    print(f"[{args.config}] {len(cases)} cases, checkers {','.join(args.checkers)}: "
          f"{dict(counts)} -> {os.path.relpath(path)}")


if __name__ == "__main__":
    main()
