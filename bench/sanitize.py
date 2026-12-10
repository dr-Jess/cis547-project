#!/usr/bin/env python3
"""Write a copy of each test case's sources with the answer key removed, for an LLM to read.

Juliet gives the answer away in its comments ("POTENTIAL FLAW", "FIX", the @description
header), in its names (bad, goodG2B, badSink, CWE415_..._bad), in its file names, in its
OMITBAD/OMITGOOD guards and in main()'s strings ("Calling bad()..."). For every case in
<out>/cases.jsonl this writes <out>/sanitized/<case>/ with:

  - every comment replaced by whitespace;
  - #ifndef OMITBAD / OMITGOOD and their #endif blanked, and the #ifdef INCLUDEMAIN block
    (main) blanked;
  - every identifier that contains "bad" or "good" (any case) or CWE<digits>
    renamed to an opaque name (fn_NNNN for names used as calls, id_NNNN otherwise),
    consistently across the case's files;
  - string literals that would give the answer away replaced by "text";
  - files renamed to file1.c, file2.cpp, header1.h, ... in a random order (seeded by the
    case name), and #include lines rewritten to match.

Line numbers are unchanged, so a report at line N of a source file is at line N of its
sanitized copy. The script fails if a sanitized file still matches LEAK_RE.

Each case directory also gets map.json:
  {"files": {original basename: sanitized name},
   "functions": {sanitized name: [[first line, function name], ...]}}
where "functions" comes from the bitcode's debug info (for mapping lines back to
functions, for example to score bugs an LLM reports by line).

Usage: bench/sanitize.py [--out bench/out]      (run in the container: needs llvm-dis)
"""

import argparse
import json
import os
import random
import re
import shutil
import sys

from build import find_cases
from common import HERE

# What must not appear anywhere in a sanitized file.
LEAK_RE = re.compile(r"bad|good|flaw|\bfix|cwe|incidental|omit|benign", re.I)
# Identifiers to rename.
RENAME_RE = re.compile(r"bad|good|cwe\d", re.I)

TOKEN_RE = re.compile(r"""
    (?P<line_comment>//[^\n]*)
  | (?P<block_comment>/\*.*?\*/)
  | (?P<string>"(?:\\.|[^"\\\n])*")
  | (?P<char>'(?:\\.|[^'\\\n])*')
  | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<other>.)
""", re.S | re.X)


def strip_comments(text):
    """Replace each comment by a space plus the newlines it contained."""
    out = []
    for m in TOKEN_RE.finditer(text):
        kind = m.lastgroup
        if kind in ("line_comment", "block_comment"):
            out.append(" " + "\n" * m.group().count("\n"))
        else:
            out.append(m.group())
    return "".join(out)


def strip_guards(text):
    """Blank the OMITBAD/OMITGOOD guard lines and the INCLUDEMAIN block (main)."""
    lines = text.split("\n")
    stack = []  # one entry per open #if: "omit", "main" or "keep"
    for i, line in enumerate(lines):
        d = line.strip()
        in_main = "main" in stack
        if re.match(r"#\s*if", d):
            if re.match(r"#\s*ifndef\s+OMIT(BAD|GOOD)\b", d):
                stack.append("omit")
                lines[i] = ""
            elif re.match(r"#\s*ifdef\s+INCLUDEMAIN\b", d):
                stack.append("main")
                lines[i] = ""
            else:
                stack.append("keep")
                if in_main:
                    lines[i] = ""
        elif re.match(r"#\s*endif", d):
            kind = stack.pop() if stack else "keep"
            if kind != "keep" or in_main:
                lines[i] = ""
        elif in_main:
            lines[i] = ""
    return "\n".join(lines)


def collect_renames(texts, rng):
    """Opaque names for every identifier RENAME_RE matches, in any of the texts."""
    called = set()
    names = set()
    for text in texts:
        for m in re.finditer(r"[A-Za-z_][A-Za-z0-9_]*", text):
            if RENAME_RE.search(m.group()):
                names.add(m.group())
                if re.match(r"\s*\(", text[m.end():]):
                    called.add(m.group())
    renames, used = {}, set()
    for name in sorted(names):
        while True:
            new = ("fn_" if name in called else "id_") + "%04d" % rng.randrange(10000)
            if new not in used:
                break
        used.add(new)
        renames[name] = new
    return renames


def rename(text, renames, includes):
    out = []
    for m in TOKEN_RE.finditer(text):
        tok, kind = m.group(), m.lastgroup
        if kind == "ident":
            tok = renames.get(tok, tok)
        elif kind == "string":
            body = tok[1:-1]
            if body in includes:
                tok = '"' + includes[body] + '"'
            elif LEAK_RE.search(body):
                tok = '"text"'
        out.append(tok)
    return "".join(out)


def case_sources(info, juliet):
    """The case's source files, including a shared header for flows 81-84."""
    if "sources" in info:
        return info["sources"]
    files = list(juliet[info["case"]])
    folder = os.path.dirname(files[0])
    for name in sorted(os.listdir(folder)):
        if name.startswith(info["case"]) and name.endswith(".h"):
            files.append(os.path.join(folder, name))
    return files


def sanitize_case(info, sources, dest, function_index):
    rng = random.Random(info["case"])
    order = list(sources)
    rng.shuffle(order)
    names, counts = {}, {"c": 0, "cpp": 0, "h": 0}
    for src in order:
        ext = src.rsplit(".", 1)[1]
        counts[ext] += 1
        names[os.path.basename(src)] = (
            f"header{counts[ext]}.h" if ext == "h" else f"file{counts['c'] + counts['cpp']}.{ext}")

    texts = {}
    for src in sources:
        with open(src, encoding="latin-1") as f:
            original = f.read()
        texts[src] = (original, strip_guards(strip_comments(original)))
    renames = collect_renames([t for _, t in texts.values()], rng)

    os.makedirs(dest, exist_ok=True)
    for src, (original, text) in texts.items():
        clean = rename(text, renames, names)
        new = names[os.path.basename(src)]
        if clean.count("\n") != original.count("\n"):
            sys.exit(f"{info['case']}: {new}: line count changed")
        for n, line in enumerate(clean.split("\n"), 1):
            if LEAK_RE.search(line):
                sys.exit(f"{info['case']}: leak in {new}:{n}: {line.strip()}")
        with open(os.path.join(dest, new), "w") as f:
            f.write(clean)

    functions = {}
    for base, (lines, fns) in function_index.items():
        if base in names:
            functions[names[base]] = [[l, fn] for l, fn in zip(lines, fns)]
    with open(os.path.join(dest, "map.json"), "w") as f:
        json.dump({"files": names, "functions": functions}, f, indent=1)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=os.path.join(HERE, "out"))
    ap.add_argument("--cases", nargs="*", help="only these cases")
    args = ap.parse_args()

    from csa import function_lines  # needs llvm-dis

    with open(os.path.join(args.out, "cases.jsonl")) as f:
        cases = [json.loads(l) for l in f]
    if args.cases:
        cases = [c for c in cases if c["case"] in set(args.cases)]
    juliet = find_cases({c["cwe"][3:] for c in cases if "sources" not in c}, None) \
        if any("sources" not in c for c in cases) else {}

    root = os.path.join(args.out, "sanitized")
    for info in cases:
        dest = os.path.join(root, info["case"])
        shutil.rmtree(dest, ignore_errors=True)
        index = function_lines(os.path.join(args.out, info["bc"]))
        sanitize_case(info, case_sources(info, juliet), dest, index)
    print(f"sanitized {len(cases)} cases -> {os.path.relpath(root)}")


if __name__ == "__main__":
    main()
