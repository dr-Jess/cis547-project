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
make bench    # run the checker and the CSA baselines on Juliet, print precision/recall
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
| `-ms-debug` | off | Print the points-to results and each function's exit heap state to stderr |

### How it works

| File | Role |
|---|---|
| `include/MemoryModel.h`, `src/MemoryModel.cpp` | Whole-module Andersen points-to analysis. Pointers point to (object, byte offset); one object per allocation site (alloca, malloc/new, global). Flow-insensitive. |
| `include/HeapState.h`, `src/HeapState.cpp` | Per-program-point state of each object: Live, Freed or MaybeFreed. |
| `include/MemSafetyAnalysis.h`, `src/MemSafetyAnalysis.cpp` | The `memsafety` pass: an intraprocedural dataflow over `HeapState`, then a check of each free, load, store and library call. |

Current limits: calls to functions defined in the module do not change the heap state (no
interprocedural analysis), and branches on constants are not pruned.

## Juliet benchmark

`make bench` does everything: builds the pass, downloads Juliet and compiles its CWE-415/416
cases to bitcode (both only the first time), runs our checker and the Clang Static Analyzer
baselines on every case, and prints:

1. our checker's scores, per CWE and per flow variant;
2. a side-by-side table of our checker and every baseline.

```sh
make bench                                  # our checker + baselines
make bench BASELINES=                       # our checker only
make bench CONFIG=fi FLAGS=-ms-pta=fi       # field-insensitive run, saved as "fi"
make bench CWE=415                          # double-free cases only
make bench SCORE_FLAGS=--must-only          # ignore conf=may reports
make bench-score                            # re-print the last scores, without running anything
make bench-baselines                        # only run the baselines
make bench-clean                            # delete cached results: the next make bench re-runs all
make juliet                                 # only fetch Juliet and build the bitcode
```

Results are cached: each run is a file in `bench/out/results/` that `make` only remakes when
something it depends on has changed, so a `make bench` with nothing changed only prints the
scores.

| Run | Re-run when this changes |
|---|---|
| Our checker | `src/`/`include/` files of the pass, `CMakeLists.txt`, `bench/run.py`, `FLAGS`, `CWE`, the bitcode |
| Each baseline | `bench/csa.py`, its checkers, `CWE`, the bitcode |

Not tracked: the clang/LLVM installation and the Juliet sources themselves; run
`make bench-clean` after changing those.

| Variable | Default | Meaning |
|---|---|---|
| `CONFIG` | `default` | Name of our checker's run; results go to `bench/out/results/<CONFIG>.jsonl` |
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
python3 bench/run.py --config default --cwe 415 416
python3 bench/csa.py --config csa --cwe 415 416 --checkers unix.Malloc alpha.security.ArrayBoundV2
python3 bench/score.py default csa --granularity=case [--must-only] [--compare-only] [--csv DIR]
```

The bitcode is only built when `bench/out/cases.jsonl` is missing: delete it after changing
`CWE` to new CWEs.

## Lab 7: divide-by-zero pass

```sh
cd test && make simple0.ll
opt -load-pass-plugin=../build/DivZeroPass.so -passes=DivZero -disable-output simple0.ll
```

To debug the pass in gdb, use the **(gdb) opt + DivZeroPass** launch config.

## Formatting

Format from the host (macOS: `brew install clang-format`): `make format` / `make check-format`.
