MAKEFLAGS += --no-builtin-rules

FORMAT_SRC:=$(shell find src include lib -type f \( -name '*.cpp' -o -name '*.h' -o -name '*.c' \) 2> /dev/null)

.PHONY: all build test format check-format submit clean

all: build test

build:
	cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo
	cmake --build build -j

test: build
	$(MAKE) -C test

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
