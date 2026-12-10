#!/usr/bin/env python3
"""Run the memsafety pass on every built Juliet case (see build.py).

    opt -load-pass-plugin=build/MemSafetyPass.so -passes='function(mem2reg),memsafety'

Each run is one configuration (a name plus extra opt flags). Results go to
<out>/results/<config>.jsonl, one line per case:
    {"case", "cwe", "flow", "status": ok|timeout|crash, "time": seconds, "reports": [...]}
where reports are the raw BUG lines.

Usage:
  bench/run.py --config standard
  bench/run.py --config fi --flags="-ms-pta=fi"
  bench/run.py --config all            # every configuration in CONFIGS below
"""

import argparse
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from common import HERE, PLUGIN, tool, PLUGIN2

# Configurations used in the evaluation. Each run passes -ms-report-may=1; score.py can
# drop may-reports afterwards, which is equivalent to -ms-report-may=0.
# Named on a strictness scale (strict, standard, cautious; see score.py): "strict" is not
# a run of its own but standard's conf=must reports.
CONFIGS = {
    "standard": "",
    # High recall, low precision: the input to bench/llm_filter.py.
    "cautious": "-ms-cautious",
    # Ablation: the same with a field-insensitive points-to analysis.
    "standard-fi": "-ms-pta=fi",
    "cautious-fi": "-ms-cautious -ms-pta=fi",
}


def run_case(info, out_dir, flags, timeout):
    bc = os.path.join(out_dir, info["bc"])
    cmd = [tool("opt"), f"-load={PLUGIN}", f"-load={PLUGIN2}", f"-load-pass-plugin={PLUGIN}", f"-load-pass-plugin={PLUGIN2}",
           "-passes=function(mem2reg),memsafety,bounds", "-disable-output", "-ms-report-may=1",
           *flags, bc]
    start = time.perf_counter()
    try:
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True, timeout=timeout)
        status = "ok" if res.returncode == 0 else "crash"
        out = res.stdout
        err = res.stderr[-2000:] if res.returncode else ""
    except subprocess.TimeoutExpired:
        status, out, err = "timeout", "", ""
    elapsed = time.perf_counter() - start
    reports = [l for l in out.splitlines() if l.startswith("BUG ")]
    rec = {"case": info["case"], "cwe": info["cwe"], "flow": info["flow"],
           "status": status, "time": round(elapsed, 4), "reports": reports}
    if err:
        rec["stderr"] = err
    return rec


def run_config(name, flags, cases, args):
    results_dir = os.path.join(args.out, "results")
    os.makedirs(results_dir, exist_ok=True)
    path = os.path.join(results_dir, name + ".jsonl")
    counts = {"ok": 0, "timeout": 0, "crash": 0}
    with ThreadPoolExecutor(args.jobs) as ex, open(path + ".tmp", "w") as f:
        futures = [ex.submit(run_case, c, args.out, flags.split(), args.timeout) for c in cases]
        for fut in futures:
            rec = fut.result()
            counts[rec["status"]] += 1
            f.write(json.dumps(rec) + "\n")
    # Only a complete run replaces the results (make uses the file to skip re-runs).
    os.replace(path + ".tmp", path)
    print(f"[{name}] {len(cases)} cases: {counts} -> {os.path.relpath(path)}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", default="standard", help="name, or 'all'")
    ap.add_argument("--flags", default=None, help="extra opt flags (default: CONFIGS[name])")
    ap.add_argument("--out", default=os.path.join(HERE, "out"))
    ap.add_argument("--cwe", nargs="*", default=None, help="only these CWEs, e.g. 415 416")
    ap.add_argument("-j", "--jobs", type=int, default=os.cpu_count())
    ap.add_argument("--timeout", type=float, default=60)
    args = ap.parse_args()

    if not os.path.exists(PLUGIN):
        sys.exit(f"{PLUGIN} not found: run `make build` first")
    with open(os.path.join(args.out, "cases.jsonl")) as f:
        cases = [json.loads(l) for l in f]
    if args.cwe:
        cases = [c for c in cases if c["cwe"] in {"CWE" + w for w in args.cwe}]

    if args.config == "all":
        for name, flags in CONFIGS.items():
            run_config(name, flags, cases, args)
    else:
        flags = args.flags if args.flags is not None else CONFIGS.get(args.config, "")
        run_config(args.config, flags, cases, args)


if __name__ == "__main__":
    main()
