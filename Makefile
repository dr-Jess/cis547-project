MAKEFLAGS += --no-builtin-rules

FORMAT_SRC:=$(shell find src include lib -type f \( -name '*.cpp' -o -name '*.h' -o -name '*.c' \) 2> /dev/null)

.PHONY: all build test format check-format submit clean bench bench-run bench-score juliet \
	bench-baselines bench-clean bench-report bench-sanitize bench-hand bench-llm \
	bench-hand-llm FORCE

# Delete a target whose recipe fails, so a broken run is never cached.
.DELETE_ON_ERROR:

# Juliet benchmark settings: override on the command line, e.g.
#   make bench CONFIG=fi FLAGS=-ms-pta=fi CWE=415
#   make bench BASELINES=       (skip the Clang Static Analyzer baselines)
# Our runs are named on a strictness scale (see README):
#   strict    the standard run's conf=must reports only (a view, not a run of its own)
#   standard  the pass with no options: CONFIG's default
#   cautious  the pass with -ms-cautious
# make bench always runs standard and cautious, the ABLATIONS, and CONFIG if it is another
# run. ABLATIONS: the same runs with a field-insensitive points-to analysis (-ms-pta=fi);
# strict-fi is a view of standard-fi. Set ABLATIONS= to skip them.
ABLATIONS ?= standard-fi cautious-fi
CONFIG ?= standard
FLAGS ?=
CWE ?= 415 416 126
SCORE_FLAGS ?= --granularity=case
JULIET_CASES := bench/out/cases.jsonl
# Clang Static Analyzer baselines: each name is a run, <name>_CHECKERS its checkers.
BASELINES ?= csa csa-newdelete
csa_CHECKERS := unix.Malloc alpha.security.ArrayBoundV2
csa-newdelete_CHECKERS := unix.Malloc cplusplus.NewDelete alpha.security.ArrayBoundV2

all: build test

build:
	cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo
	cmake --build build -j

test: build
	$(MAKE) -C test

# Download Juliet (once) and compile the test cases to bitcode (once).
juliet: $(JULIET_CASES)

bench/juliet/testcases:
	bench/fetch_juliet.sh

$(JULIET_CASES): | bench/juliet/testcases
	python3 bench/build.py --cwe $(CWE)

# Results are cached: each run is a file target in bench/out/results/ that is only remade
# when something it depends on changes. Our checker's run depends on the plugin's sources,
# the bitcode, bench/run.py and its options (FLAGS, CWE); a baseline's on the bitcode,
# bench/csa.py and its options (checkers, CWE). `make bench-clean` forces a full re-run.
RESULTS := bench/out/results
PLUGIN := build/MemSafetyPass.so
PLUGIN_SRC := CMakeLists.txt src/MemoryModel.cpp src/HeapState.cpp src/MemSafetyAnalysis.cpp \
	include/MemoryModel.h include/HeapState.h include/MemSafetyAnalysis.h
# strict is a view of standard's results (see bench/score.py), so it runs standard.
OUR_RUN := $(if $(filter strict,$(CONFIG)),standard,$(CONFIG))
OUR_RUNS := $(sort standard cautious $(ABLATIONS) $(OUR_RUN))
OUR_RESULTS := $(foreach r,$(OUR_RUNS),$(RESULTS)/$(r).jsonl)
BASELINE_RESULTS := $(foreach b,$(BASELINES),$(RESULTS)/$(b).jsonl)
# The hand-written programs (bench/handwritten/): the same runs, in their own directory.
HAND := bench/out-hand
HAND_CASES := $(HAND)/cases.jsonl
HAND_RUNS := standard cautious $(ABLATIONS)
HAND_RESULTS := $(sort $(foreach r,$(HAND_RUNS),$(HAND)/results/$(r).jsonl) \
	$(foreach b,$(BASELINES),$(HAND)/results/$(b).jsonl))

# Run whatever is out of date (our runs, the baselines, and the same on the hand-written
# programs), then print every score: see bench/report.py. The LLM-checked results
# (cautious-llm) are only read, never re-made: they come from bench/llm_filter.py, which
# runs on the host (make bench-llm).
bench: $(OUR_RESULTS) $(BASELINE_RESULTS) $(HAND_RESULTS)
	$(MAKE) bench-report

bench-run: $(RESULTS)/$(OUR_RUN).jsonl

bench-baselines: $(BASELINE_RESULTS)

# Re-print every score without running anything.
bench-report:
	python3 bench/report.py --runs strict standard cautious \
		$(filter-out strict standard cautious $(ABLATIONS) strict-fi,$(CONFIG)) \
		--baselines $(BASELINES) --ablations $(ABLATIONS)

# Our CONFIG run in detail: per CWE and per flow variant, then against the baselines.
bench-score:
	python3 bench/score.py $(CONFIG) $(SCORE_FLAGS)
	$(if $(BASELINES),python3 bench/score.py $(CONFIG) $(BASELINES) $(SCORE_FLAGS) --compare-only)

# Deletes the static results only: the LLM results (cautious-llm) cost LLM calls to re-make.
bench-clean:
	rm -f $(RESULTS)/*.args $(filter-out %-llm.jsonl,$(wildcard $(RESULTS)/*.jsonl))
	rm -f $(HAND_CASES) $(filter-out %-llm.jsonl,$(wildcard $(HAND)/results/*.jsonl))

$(PLUGIN): $(PLUGIN_SRC)
	cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo
	cmake --build build -j --target MemSafetyPass
	touch $@

# <run>.args holds a run's options. It is rewritten only when they change, so its
# timestamp tells make whether the options differ from the cached run's.
define ARGS_RULE
$(RESULTS)/$(1).args: FORCE
	@mkdir -p $$(@D)
	@echo '$(2)' | cmp -s - $$@ || echo '$(2)' > $$@
endef

# One rule per run of ours. CONFIG's run gets FLAGS; the others get their options from
# CONFIGS in bench/run.py (a dependency, so changing them re-runs).
define OUR_RULE
$(call ARGS_RULE,$(1),$(2) | $(CWE))
$(RESULTS)/$(1).jsonl: $(PLUGIN) $(JULIET_CASES) bench/run.py bench/common.py $(RESULTS)/$(1).args
	python3 bench/run.py --config $(1) --cwe $(CWE) $(if $(2),--flags="$(2)")
endef
$(foreach r,$(OUR_RUNS),$(eval $(call OUR_RULE,$(r),$(if $(filter $(r),$(OUR_RUN)),$(FLAGS)))))

$(HAND_CASES): bench/build_hand.py bench/build.py bench/handwritten/labels.json \
		$(wildcard bench/handwritten/*.c)
	python3 bench/build_hand.py --out $(HAND)

$(foreach r,$(HAND_RUNS),$(HAND)/results/$(r).jsonl): $(HAND)/results/%.jsonl: \
		$(PLUGIN) $(HAND_CASES) bench/run.py bench/common.py
	python3 bench/run.py --out $(HAND) --config $*

define BASELINE_RULE
$(call ARGS_RULE,$(1),$($(1)_CHECKERS) | $(CWE))
$(RESULTS)/$(1).jsonl: $(JULIET_CASES) bench/csa.py bench/build.py bench/common.py $(RESULTS)/$(1).args
	python3 bench/csa.py --config $(1) --cwe $(CWE) --checkers $($(1)_CHECKERS)
endef
$(foreach b,$(BASELINES),$(eval $(call BASELINE_RULE,$(b))))

define HAND_BASELINE_RULE
$(HAND)/results/$(1).jsonl: $(HAND_CASES) bench/csa.py bench/common.py
	python3 bench/csa.py --out $(HAND) --config $(1) --checkers $($(1)_CHECKERS)
endef
$(foreach b,$(BASELINES),$(eval $(call HAND_BASELINE_RULE,$(b))))

FORCE:

# LLM filter (see README). In the container: bench-sanitize and bench-hand (make bench runs
# the cautious run). On the host (needs Python 3.10+ and a logged-in `claude`; these CALL THE
# LLM): bench-llm and bench-hand-llm. LLM_FLAGS go to bench/llm_filter.py, e.g.
# LLM_FLAGS="--samples 5 -j 8".
LLM_SUBSET ?= bench/llm_subset.txt
LLM_FLAGS ?=

bench-sanitize: $(JULIET_CASES)
	python3 bench/sanitize.py

bench-hand: $(HAND_RESULTS)
	python3 bench/sanitize.py --out $(HAND)

bench-llm:
	python3 bench/llm_filter.py --config cautious --subset $(LLM_SUBSET) $(LLM_FLAGS)
	$(MAKE) bench-report

bench-hand-llm:
	python3 bench/llm_filter.py --out $(HAND) --config cautious $(LLM_FLAGS)
	$(MAKE) bench-report

# format/check-format: run on the host (brew install clang-format). The course image has no
# clang-format, and .clang-format needs version 16+.
format:
	clang-format -i ${FORMAT_SRC}

check-format:
	clang-format --dry-run -Werror ${FORMAT_SRC}

# Zip the sources (no build output) for handing in.
submit: clean
	chown -R --reference=CMakeLists.txt .
	rm -f /tmp/submission.zip
	zip -r /tmp/submission.zip * -x '*.DS_Store' 2> /dev/null
	mv /tmp/submission.zip ./submission.zip
	chown --reference=CMakeLists.txt submission.zip
	echo "submission.zip created successfully."

clean:
	$(MAKE) -C test clean > /dev/null
	rm -rf build
	rm -f submission.zip
