MAKEFLAGS += --no-builtin-rules

FORMAT_SRC:=$(shell find src include lib -type f \( -name '*.cpp' -o -name '*.h' -o -name '*.c' \) 2> /dev/null)

.PHONY: all build test format check-format submit clean bench bench-run bench-score juliet \
	bench-baselines bench-clean FORCE

# Delete a target whose recipe fails, so a broken run is never cached.
.DELETE_ON_ERROR:

# Juliet benchmark settings: override on the command line, e.g.
#   make bench CONFIG=fi FLAGS=-ms-pta=fi CWE=415 SCORE_FLAGS=--must-only
#   make bench BASELINES=       (skip the Clang Static Analyzer baselines)
CONFIG ?= default
FLAGS ?=
CWE ?= 415 416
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
OUR_RESULT := $(RESULTS)/$(CONFIG).jsonl
BASELINE_RESULTS := $(foreach b,$(BASELINES),$(RESULTS)/$(b).jsonl)

# Run whatever is out of date, then print our scores and the side-by-side table.
bench: $(OUR_RESULT) $(BASELINE_RESULTS)
	$(MAKE) bench-score

bench-run: $(OUR_RESULT)

bench-baselines: $(BASELINE_RESULTS)

# Re-print the scores of the last runs without running anything.
bench-score:
	python3 bench/score.py $(CONFIG) $(SCORE_FLAGS)
	$(if $(BASELINES),python3 bench/score.py $(CONFIG) $(BASELINES) $(SCORE_FLAGS) --compare-only)

bench-clean:
	rm -rf $(RESULTS)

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

$(eval $(call ARGS_RULE,$(CONFIG),$(FLAGS) | $(CWE)))
$(OUR_RESULT): $(PLUGIN) $(JULIET_CASES) bench/run.py bench/common.py $(RESULTS)/$(CONFIG).args
	python3 bench/run.py --config $(CONFIG) --cwe $(CWE) $(if $(FLAGS),--flags="$(FLAGS)")

define BASELINE_RULE
$(call ARGS_RULE,$(1),$($(1)_CHECKERS) | $(CWE))
$(RESULTS)/$(1).jsonl: $(JULIET_CASES) bench/csa.py bench/build.py bench/common.py $(RESULTS)/$(1).args
	python3 bench/csa.py --config $(1) --cwe $(CWE) --checkers $($(1)_CHECKERS)
endef
$(foreach b,$(BASELINES),$(eval $(call BASELINE_RULE,$(b))))

FORCE:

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
