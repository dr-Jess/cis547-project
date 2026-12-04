# CIS 547 Project

## Environment

This uses the same dev container as the `cis547vm` labs. 1. Open this folder (the repo root) in VS Code.
2. F1 → **Dev Containers: Reopen in Container**.

## Commands (inside the container)

```sh
make build    # cmake configure + build into build/
make test     # compile test/*.c to .ll, run the pass, write test/<name>.out/.err
make clean
make submit   # clean, then zip the sources into submission.zip
```

Run a test by hand:

```sh
cd test && make simple0.ll
opt -load-pass-plugin=../build/DivZeroPass.so -passes=DivZero -disable-output simple0.ll
```

To debug the pass in gdb, use the **(gdb) opt + DivZeroPass** launch config.

Format from the host (macOS: `brew install clang-format`): `make format` / `make check-format`.
