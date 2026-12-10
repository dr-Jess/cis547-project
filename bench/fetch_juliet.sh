#!/usr/bin/env bash
# Download the Juliet C/C++ 1.3 test suite (NIST SARD) and keep only the CWEs we target:
# CWE-415 (double free), CWE-416 (use after free), CWE-122 (heap buffer overflow),
# plus testcasesupport/ (io.c, std_testcase.h).
#
# Usage: bench/fetch_juliet.sh [dest]   (default: bench/juliet)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
DEST="${1:-$HERE/juliet}"
URL="https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-c-cplusplus-v1-3.zip"

if [ -d "$DEST/testcases" ]; then
  echo "Juliet already in $DEST"
  exit 0
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
echo "Downloading Juliet 1.3..."
curl -fL --retry 3 -o "$TMP/juliet.zip" "$URL"

echo "Extracting CWE415, CWE416, CWE122, CWE126 and testcasesupport..."
unzip -q "$TMP/juliet.zip" \
  'C/testcases/CWE415_*' 'C/testcases/CWE416_*' 'C/testcases/CWE126_*' 'C/testcases/CWE122_*' \
  'C/testcasesupport/*' -d "$TMP/x"
mkdir -p "$DEST"
mv "$TMP/x/C/testcases" "$TMP/x/C/testcasesupport" "$DEST/"
echo "Done: $DEST"
find "$DEST/testcases" -name '*.c' -o -name '*.cpp' | wc -l | xargs echo "source files:"
