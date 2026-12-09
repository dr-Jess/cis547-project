#!/usr/bin/env python3
"""Filter a run's conf=may reports with an LLM.

Run this on the host, not in the container: it needs only Python 3.10+, the files that
make bench / sanitize.py wrote under bench/out*/, and a logged-in `claude` CLI.

For every case of --subset, take the reports of results/<config>.jsonl
that are conf=may and of the case's own CWE (the only ones score.py counts), and ask the
LLM about all of them in one prompt per case (bench/llm/filter.txt), showing the case's
sanitized sources (sanitize.py). Each case is sampled --samples times; a report is kept if
at least half of the replies that follow the format call it real (all are kept if none
does). conf=must reports, reports of other CWEs and reports in system headers are kept
without asking.
Writes results/<config>-llm.jsonl.

It runs only the cases of --subset (default: all cases) and merges them into the results
file, replacing earlier results for those cases only. `make bench` (bench/report.py)
reports whatever results are there; it never calls the LLM. Score them with
    bench/score.py <configs> --subset <the same subset file>

Every prompt, raw reply and session transcript is kept under <out>/llm/<result name>/<case>/
(prompt.txt, sampleNN.json, transcriptNN.log). A sample whose reply is there, for the same
prompt and model, and follows the format, is not asked again, so an interrupted run resumes
where it stopped. A reply that does not follow the format (for example a usage-limit
message instead of an answer) is asked again.

Usage:
  bench/llm_filter.py --config cautious --subset bench/llm_subset.txt
  bench/llm_filter.py --out bench/out-hand --config cautious          # hand-written programs
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from common import HERE
from score import BUG_RE, load_cases, load_subset

PROMPTS = os.path.join(HERE, "llm")
MODEL = "claude-opus-5-5"
TIMEOUT_SECONDS = 900
KINDS = {"CWE-415": "double-free", "CWE-416": "use-after-free"}


# ---------------------------------------------------------------------------------------
# Prompts
# ---------------------------------------------------------------------------------------

def template(name):
    with open(os.path.join(PROMPTS, name)) as f:
        text = f.read()
    with open(os.path.join(PROMPTS, "common.txt")) as f:
        return text.replace("{{COMMON}}", f.read().strip())


def load_sanitized(out_dir, case):
    """({sanitized name: text}, map.json) of one case."""
    folder = os.path.join(out_dir, "sanitized", case)
    with open(os.path.join(folder, "map.json")) as f:
        mapping = json.load(f)
    files = {}
    for name in sorted(mapping["files"].values()):
        with open(os.path.join(folder, name)) as f:
            files[name] = f.read()
    return files, mapping


def show_sources(files):
    """Every file with its line numbers; blank lines are left out."""
    parts = []
    for name, text in files.items():
        lines = text.split("\n")
        width = len(str(len(lines)))
        numbered = "\n".join(f"{n:>{width}} | {line.rstrip()}"
                             for n, line in enumerate(lines, 1) if line.strip())
        parts.append(f"### {name}\n\n```\n{numbered}\n```")
    return "\n\n".join(parts)


def show_sites(sites, files):
    rows = []
    for i, (name, line, cwe) in enumerate(sites, 1):
        code = files[name].split("\n")[line - 1].strip()
        rows.append(f"{i}. {name} line {line}, {KINDS[cwe]}: `{code}`")
    return "\n".join(rows)


# ---------------------------------------------------------------------------------------
# The LLM: Claude Code's non-interactive CLI, as in labs 5 and 8
# ---------------------------------------------------------------------------------------

def prompt_llm(prompt, transcript_path, model):
    """Send the prompt and return the final reply exactly as received.

    Each call runs in a fresh, empty directory with no tools, no MCP servers, no settings
    files, no memory and no saved session, so the reply depends only on the prompt.
    """
    command = [
        "claude", "-p",
        "--model", model,
        "--tools", "",
        "--strict-mcp-config",
        "--setting-sources", "",
        "--no-session-persistence",
        "--output-format", "stream-json", "--verbose",
    ]
    env = dict(os.environ, CLAUDE_CODE_DISABLE_AUTO_MEMORY="1")
    work_dir = tempfile.mkdtemp(prefix="llm_filter_")
    try:
        result = subprocess.run(command, input=prompt, capture_output=True, text=True,
                                cwd=work_dir, env=env, timeout=TIMEOUT_SECONDS)
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)
    with open(transcript_path, "w") as f:
        f.write(f"# exit code: {result.returncode}\n# --- stdout (stream-json) ---\n"
                f"{result.stdout}# --- stderr ---\n{result.stderr}")
    reply = None
    for line in result.stdout.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict) and event.get("type") == "result":
            reply = event.get("result")
    if reply is None:
        raise RuntimeError(f"no reply from claude (exit code {result.returncode}); "
                           f"see {transcript_path}")
    return reply


def sample(prompt, folder, index, model, valid):
    """The reply of sample `index`, from the cache when the prompt and model match and the
    cached reply is `valid`."""
    key = hashlib.sha256((model + "\n" + prompt).encode()).hexdigest()
    reply_path = os.path.join(folder, f"sample{index:02}.json")
    key_path = os.path.join(folder, f"sample{index:02}.key")
    if os.path.exists(reply_path) and os.path.exists(key_path):
        with open(key_path) as f:
            if f.read().strip() == key:
                with open(reply_path) as f:
                    reply = f.read()
                if valid(reply):
                    return reply
    reply = prompt_llm(prompt, os.path.join(folder, f"transcript{index:02}.log"), model)
    with open(reply_path, "w") as f:
        f.write(reply)
    with open(key_path, "w") as f:
        f.write(key)
    return reply


def parse_json(reply, key):
    """The list under `key` of a reply that is one JSON object with only that key."""
    text = reply.strip()
    fenced = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", text, re.S)
    if fenced:
        text = fenced.group(1)
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict) or set(obj) != {key} or not isinstance(obj[key], list):
        return None
    return obj[key]


def parse_verdicts(reply, n):
    """{id: real} for ids 1..n, or None if the reply does not follow the format."""
    items = parse_json(reply, "verdicts")
    if items is None:
        return None
    verdicts = {}
    for item in items:
        if (not isinstance(item, dict) or set(item) != {"id", "reason", "real"}
                or type(item["id"]) is not int or type(item["real"]) is not bool):
            return None
        verdicts[item["id"]] = item["real"]
    return verdicts if set(verdicts) == set(range(1, n + 1)) else None


# ---------------------------------------------------------------------------------------
# One case
# ---------------------------------------------------------------------------------------

def filter_case(rec, info, args, folder, pool):
    """rec with the LLM's false alarms removed from its reports."""
    cwe = "CWE-" + info["cwe"][3:]
    if rec["status"] != "ok":
        return rec
    files, mapping = load_sanitized(args.out, info["case"])
    sanitized_name = mapping["files"]

    sites, site_of = [], {}
    for report in rec["reports"]:
        m = BUG_RE.match(report)
        if not m or m.group(1) != cwe or m.group(6) != "may":
            continue
        # A report inside a system header (e.g. the C++ library) is not in the case's
        # sources; it is in a library function, which score.py never counts.
        if os.path.basename(m.group(3)) not in sanitized_name:
            continue
        site = (sanitized_name[os.path.basename(m.group(3))], int(m.group(4)), cwe)
        if site not in sites:
            sites.append(site)
        site_of[report] = site
    if not sites:
        return dict(rec, llm={"sites": 0})

    prompt = (template("filter.txt")
              .replace("{{SOURCES}}", show_sources(files))
              .replace("{{SITES}}", show_sites(sites, files)))
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, "prompt.txt"), "w") as f:
        f.write(prompt)
    follows = lambda reply: parse_verdicts(reply, len(sites)) is not None
    replies = list(pool.map(lambda i: sample(prompt, folder, i, args.model, follows),
                            range(1, args.samples + 1)))

    valid = [v for v in (parse_verdicts(r, len(sites)) for r in replies) if v is not None]
    real = Counter(i for v in valid for i, is_real in v.items() if is_real)
    keep = {site for i, site in enumerate(sites, 1)
            if not valid or 2 * real[i] >= len(valid)}
    reports = [r for r in rec["reports"] if r not in site_of or site_of[r] in keep]
    if not valid:
        print(f"  {info['case']}: no reply follows the format, all reports kept",
              file=sys.stderr)
    return dict(rec, reports=reports, llm={
        "sites": len(sites), "kept": len(keep), "valid_samples": len(valid)})


# ---------------------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", default="cautious", help="the run to filter")
    ap.add_argument("--out", default=os.path.join(HERE, "out"))
    ap.add_argument("--subset", help="only these cases (a file from subset.py)")
    ap.add_argument("--samples", type=int, default=3)
    ap.add_argument("--model", default=MODEL)
    ap.add_argument("-j", "--jobs", type=int, default=4, help="LLM calls at a time")
    args = ap.parse_args()

    if shutil.which("claude") is None:
        sys.exit("claude not found: run this on the host, where Claude Code is installed")
    cases = load_cases(args.out)
    only = load_subset(args.subset) if args.subset else set(cases)
    if not os.path.isdir(os.path.join(args.out, "sanitized")):
        sys.exit(f"{args.out}/sanitized not found: run bench/sanitize.py in the container")

    name = f"{args.config}-llm"
    llm_dir = os.path.join(args.out, "llm", name)
    results_dir = os.path.join(args.out, "results")
    with open(os.path.join(results_dir, args.config + ".jsonl")) as f:
        todo = [r for r in map(json.loads, f) if r["case"] in only]

    # Cases run one after another per worker; samples share one pool of LLM calls.
    with ThreadPoolExecutor(args.jobs) as pool, ThreadPoolExecutor(args.jobs) as cases_pool:
        def one(rec):
            info = cases[rec["case"]]
            folder = os.path.join(llm_dir, info["case"])
            return filter_case(rec, info, args, folder, pool)

        done = []
        for i, result in enumerate(cases_pool.map(one, todo), 1):
            done.append(result)
            print(f"[{name}] {i}/{len(todo)} {result['case']}: "
                  f"{json.dumps(result.get('llm', {}))}", file=sys.stderr)

    # Merge into earlier runs (e.g. on other cases): only this run's cases are replaced.
    path = os.path.join(results_dir, name + ".jsonl")
    merged = {}
    if os.path.exists(path):
        with open(path) as f:
            merged = {r["case"]: r for r in map(json.loads, f)}
    merged.update({r["case"]: r for r in done})
    with open(path + ".tmp", "w") as f:
        for case in sorted(merged):
            f.write(json.dumps(merged[case]) + "\n")
    os.replace(path + ".tmp", path)
    print(f"[{name}] {len(done)} cases -> {os.path.relpath(path)}")


if __name__ == "__main__":
    main()
