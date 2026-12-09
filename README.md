# CIS 547 Project

A static checker for double free (CWE-415) and use after free (CWE-416) in C/C++, written as an
LLVM 14 pass and evaluated on the NIST Juliet test suite. It grew out of the lab 7
divide-by-zero analysis, which is still built alongside it.

## Environment

This uses the same dev container as the `cis547vm` labs. 1. Open this folder (the repo root) in VS Code.
2. F1 → **Dev Containers: Reopen in Container**.

## Commands (inside the container)

```sh
make build    # cmake configure + build into build/ (MemSafetyPass.so and DivZeroPass.so)
make bench    # run the checker (strict, standard, cautious) and the CSA baselines, print every score
make test     # lab 7: run the divide-by-zero pass on test/*.c
make clean
make submit   # clean, then zip the sources into submission.zip
```

## Memory-safety checker

### Run it on a file

```sh
clang -g -O0 -Xclang -disable-O0-optnone -fno-discard-value-names -emit-llvm -c foo.c -o foo.bc
opt -load=build/MemSafetyPass.so -load-pass-plugin=build/MemSafetyPass.so \
    -passes='function(mem2reg),memsafety' -disable-output foo.bc
```

Each bug is printed as one line:

```
BUG CWE-415 double-free foo.c:11 fn=dfree conf=must
BUG CWE-416 use-after-free foo.c:14 fn=uaf conf=may
```

`conf=must`: every object the pointer may refer to is freed. `conf=may`: at least one may be.

Options (the `-load=` above is what makes them visible to `opt`):

| Option | Default | Meaning |
|---|---|---|
| `-ms-pta=fs\|fi` | `fs` | Field-sensitive (byte offsets) or field-insensitive pointer analysis |
| `-ms-report-may=0\|1` | `1` | Also print `conf=may` reports |
| `-ms-cautious` | off | High recall, low precision: calls to defined functions, and callers, may free anything the callee or any free in the module may free (see below) |
| `-ms-debug` | off | Print the points-to results and each function's exit heap state to stderr |

### How it works

| File | Role |
|---|---|
| `include/MemoryModel.h`, `src/MemoryModel.cpp` | Whole-module Andersen points-to analysis. Pointers point to (object, byte offset); one object per allocation site (alloca, malloc/new, global). Flow-insensitive. |
| `include/HeapState.h`, `src/HeapState.cpp` | Per-program-point state of each object: Live, Freed or MaybeFreed. |
| `include/MemSafetyAnalysis.h`, `src/MemSafetyAnalysis.cpp` | The `memsafety` pass: an intraprocedural dataflow over `HeapState`, then a check of each free, load, store and library call. |

Current limits: without `-ms-cautious`, calls to functions defined in the module do not
change the heap state (no interprocedural analysis), and branches on constants are not
pruned.

With `-ms-cautious`, the pass guesses across calls instead, always as `conf=may`:

- after a call to a defined function (directly, through a function pointer or through an
  alias such as a C++ `C1`/`D1` constructor or destructor), every object the callee or its
  transitive callees may free is MaybeFreed;
- at the entry of every function except `main`, every object some free in the module may
  release is MaybeFreed (a caller may have freed it), except objects the function allocates
  itself.

This finds every Juliet bug (recall 1.000) at precision 0.724. The false alarms are left to
the LLM filter below.

### Runs: strict, standard, cautious

The benchmark scores the checker at three strictness levels, from fewest reports to most:

| Run | What it is | Precision / recall (Juliet, all cases) |
|---|---|---|
| `strict` | the pass with no options, counting only its `conf=must` reports | 1.000 / 0.152 |
| `standard` | the pass with no options, all reports | 0.974 / 0.564 |
| `cautious` | the pass with `-ms-cautious`, all reports | 0.724 / 1.000 |
| `cautious-llm` | `cautious`, with its `conf=may` reports checked by an LLM | 1.000 / 1.000 (210 cases) |

`strict` is not a run of its own: it is `standard`'s results with the `conf=may` reports left
out (`bench/score.py` and `bench/report.py` both accept the name). Most real Juliet bugs that
`standard` finds are `conf=may`, because Juliet wraps them in branches on constants such as
`if (GLOBAL_CONST_TRUE)`, which the pass does not evaluate.

### Ablation: field sensitivity

`standard-fi`, `cautious-fi` and `strict-fi` are the same runs with a field-insensitive
points-to analysis (`-ms-pta=fi`: every byte offset of an object is one cell). `make bench`
runs them (`ABLATIONS=` skips them) and the report shows each next to its field-sensitive
twin.

| Run | Juliet, all cases (P / R) | Hand-written, 20 programs (P / R) |
|---|---|---|
| `strict` / `strict-fi` | 1.000 / 0.152 both | 0.750 / 0.300 vs 0.500 / 0.100 |
| `standard` / `standard-fi` | 0.974 / 0.564 both | 0.625 / 0.500 vs 0.500 / 0.500 |
| `cautious` / `cautious-fi` | 0.724 / 1.000 both | 0.500 / 1.000 both |

Juliet never frees one pointer field of a struct while another stays live, so it cannot
show the difference. Hand-written programs `p17`-`p20` do: a struct with two pointer fields,
one freed and then the other used (`p17`, correct) or the freed one used (`p18`, bug); and
the two freed (`p19`, correct) or one freed twice (`p20`, bug). Field-insensitively, freeing
one field may free the other, which gives false alarms on `p17` and `p19`, and turns the
certain (`conf=must`) reports on `p18` and `p20` into `conf=may`, which `strict` drops. In
cautious mode it makes no difference: the entry assumption already flags all four.

## Juliet benchmark

`make bench` does everything: builds the pass, downloads Juliet and compiles its CWE-415/416
cases to bitcode (both only the first time), runs our checker (`standard`, `cautious`, the
field-insensitive ablation runs, and `CONFIG` if it is another run) and the Clang Static Analyzer baselines on every case and
on the hand-written programs, and prints every score (`bench/report.py`):

1. Juliet, all cases: `strict`, `standard`, `cautious` and the baselines, per CWE.
2. Juliet, the cases the LLM filter ran on (`bench/llm_subset.txt`): the same plus
   `cautious-llm`, with how many cases got well-formed LLM replies.
3. The hand-written programs: our runs, `cautious-llm` and
   the baselines.
4. The field-sensitivity ablation, on Juliet and on the hand-written programs.

`make bench` never calls the LLM: it reports the `cautious-llm` results that are already
there (see [LLM filter](#llm-filter)), and warns if they were made from an older cautious run.

```sh
make bench                                  # everything (runs what is out of date)
make bench BASELINES=                       # without the baselines
make bench CONFIG=myrun FLAGS=-ms-debug     # an extra run with other options, saved as "myrun"
make bench CWE=415                          # double-free cases only
make bench-report                           # re-print every score, without running anything
make bench-score                            # our CONFIG run in detail: per CWE and flow variant
make bench-score CONFIG=strict              # the same for strict (conf=must reports only)
make bench-baselines                        # only run the baselines
make bench-clean                            # delete cached static results (keeps LLM results)
make juliet                                 # only fetch Juliet and build the bitcode
```

Results are cached: each run is a file in `bench/out/results/` that `make` only remakes when
something it depends on has changed, so a `make bench` with nothing changed only prints the
scores.

| Run | Re-run when this changes |
|---|---|
| Our checker (`standard`, `cautious`, `CONFIG`) | `src/`/`include/` files of the pass, `CMakeLists.txt`, `bench/run.py`, `FLAGS`, `CWE`, the bitcode |
| Hand-written programs | the same, plus `bench/handwritten/` and `bench/build_hand.py` |
| Each baseline | `bench/csa.py`, its checkers, `CWE`, the bitcode |

Not tracked: the clang/LLVM installation and the Juliet sources themselves; run
`make bench-clean` after changing those.

| Variable | Default | Meaning |
|---|---|---|
| `CONFIG` | `standard` | Name of our checker's run; results go to `bench/out/results/<CONFIG>.jsonl` (`strict` reads `standard.jsonl`) |
| `FLAGS` | (none) | Extra `opt` options, e.g. `-ms-pta=fi` |
| `BASELINES` | `csa csa-newdelete` | Baseline runs (see below); empty to skip them |
| `CWE` | `415 416` | CWEs to run (and to build bitcode for) |
| `SCORE_FLAGS` | `--granularity=case` | Options for `bench/score.py`; `SCORE_FLAGS=` scores per function |

Scoring: Juliet labels functions, not lines. A report in a `bad` function is a true positive, a
report in a `good` function a false positive. With `--granularity=case` (the default here) each
test case counts once as a bad half and once as a good half, which is the fairer recall measure
for cases whose bug spans several functions. Only reports of the case's own CWE count.

### Baselines: Clang Static Analyzer

| Baseline | CSA checkers |
|---|---|
| `csa` | `unix.Malloc`, `alpha.security.ArrayBoundV2` |
| `csa-newdelete` | the same plus `cplusplus.NewDelete` |

`unix.Malloc` only covers `malloc`/`free`, so `csa` misses all of Juliet's C++ `new`/`delete`
cases; `csa-newdelete` is the fair comparison. To add a baseline, add its name to `BASELINES`
and its checkers as `<name>_CHECKERS` in the `Makefile`.

`bench/csa.py` analyses each source file of a case separately (CSA works per translation
unit), keeps only warnings of the listed checkers, maps them to CWEs by their text ("Attempt to
free released memory" → CWE-415, "Use of memory after it is freed" → CWE-416, "Out of bound" →
CWE-122) and attributes each to the function containing it, using the case's bitcode debug
info. All CSA reports count as `conf=must`. Its ms/case includes parsing the C source, so it is
not directly comparable with our checker's, which starts from bitcode.

The scripts can also be run directly:

```sh
bench/fetch_juliet.sh                         # download Juliet into bench/juliet/
python3 bench/build.py --cwe 415 416          # compile cases into bench/out/bc/, write cases.jsonl
python3 bench/run.py --config standard --cwe 415 416
python3 bench/csa.py --config csa --cwe 415 416 --checkers unix.Malloc alpha.security.ArrayBoundV2
python3 bench/score.py strict standard cautious csa --granularity=case [--compare-only] [--csv DIR]
```

The bitcode is only built when `bench/out/cases.jsonl` is missing: delete it after changing
`CWE` to new CWEs.

## LLM filter

`bench/llm_filter.py` asks an LLM (Claude Opus through `claude -p`, as in labs 5 and 8)
whether each `conf=may` report of the cautious run is a real bug, and drops the ones it calls
false alarms. Results are written like any other run (`results/cautious-llm.jsonl`), so
`make bench` reports them next to the other runs.

| Step | Script | Where |
|---|---|---|
| Cautious run | `make bench` | container |
| Sanitize the sources | `make bench-sanitize` (`bench/sanitize.py`) | container (needs `llvm-dis`) |
| Sanitize the hand-written set | `make bench-hand` | container |
| Filter the Juliet subset, then report (calls the LLM) | `make bench-llm` | host |
| Filter the hand-written set, then report (calls the LLM) | `make bench-hand-llm` | host |

The LLM steps run on the host because they need a logged-in `claude`. They only read and
write files under `bench/out*/`, which the container also sees.

- **Sanitizing** (`bench/sanitize.py`). Juliet's comments ("POTENTIAL FLAW", "FIX"), names
  (`bad`, `goodG2BSink`, `CWE415_..._bad`), file names, `OMITBAD` guards and `main` give the
  answer away. The sanitized copy in `bench/out/sanitized/<case>/` has no comments, opaque
  names (`fn_1796`) and files `file1.c`, ... in a random order. Line numbers are unchanged,
  and the script fails if a sanitized file still contains `bad`, `good`, `flaw`, `fix`,
  `cwe`, `omit`, `incidental` or `benign`. Two leaks are left: the order of the functions
  inside a file, and the LLM may know Juliet's templates from training.
- **Hand-written set** (`bench/handwritten/`). For the second leak: 20 small programs (815
  lines) in pairs, a bug and a near miss that cautious mode also flags (a list freed while
  walking it, a cache entry used after eviction, an error path that frees, `realloc`,
  aliased fields, reference counting, a global freed at shutdown, and two pairs on distinct
  struct fields for the field-sensitivity ablation). The ground truth is only in
  `labels.json`, which the LLM never sees. Built into `bench/out-hand/`.
- **Subset** (`bench/subset.py`). LLM calls are slow, so the Juliet filter runs on a fixed
  stratified sample, `bench/llm_subset.txt`: 3 random cases (fixed seed) from every
  (CWE, flow variant) group, 210 cases, so every bug pattern is covered. On it the cautious
  run's precision is 0.722, against 0.724 on all cases. `score.py --subset FILE` scores any
  run on the same cases.
- **Filter** (prompt `bench/llm/filter.txt`). One prompt per case: the sanitized sources
  plus a numbered list of its `conf=may` reports of the case's CWE. Three samples; a report
  is kept if at least half of the well-formed replies call it real. `conf=must` reports are
  kept without asking, and so are all reports of a case with no well-formed reply.

Every prompt, raw reply and transcript is kept in `bench/out*/llm/<run>/<case>/`. A reply is
reused when its prompt and model are unchanged and it follows the format, so re-running
only calls the LLM for what is new or failed. Runs on different cases are merged into one
results file.

```sh
make bench-llm                               # bench/llm_subset.txt (default)
make bench-llm LLM_FLAGS="--samples 5 -j 8"
```

### Results so far

The prompt was written once and never tuned on either set. Every case got 3 well-formed
replies.

- **Juliet subset** (`bench/llm_subset.txt`, 210 cases): the cautious run goes from
  precision 0.722 to 1.000, with recall still 1.000, against CSA's (`csa-newdelete`) recall
  of 0.486.
- **Hand-written set** (20 programs): the cautious run goes from precision 0.500 to 1.000,
  with recall still 1.000, against CSA's 1.000 / 0.900. The LLM judged 57 warnings and kept
  10 (one per buggy program); the 3 samples agreed on every one. The reasons it gives are
  the path facts the static analysis lacks, e.g. on `p13`: "Retain raises refs to 2, so the
  first release only drops it to 1 and the second release frees s->bytes exactly once."

A control that let the LLM find the bugs on its own, with no static reports, also scored
1.000 on 70 Juliet cases, so on Juliet these numbers say little about how much the static
analysis helps the LLM. That control was not run on the hand-written set.

## Lab 7: divide-by-zero pass

```sh
cd test && make simple0.ll
opt -load-pass-plugin=../build/DivZeroPass.so -passes=DivZero -disable-output simple0.ll
```

To debug the pass in gdb, use the **(gdb) opt + DivZeroPass** launch config.

## Formatting

Format from the host (macOS: `brew install clang-format`): `make format` / `make check-format`.
