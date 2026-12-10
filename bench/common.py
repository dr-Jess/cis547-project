"""Helpers shared by the benchmark scripts."""

import functools
import os
import shutil
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PLUGIN = os.path.join(ROOT, "build", "MemSafetyPass.so")
PLUGIN2 = os.path.join(ROOT, "build", "BoundsAnalysis.so")



@functools.lru_cache(maxsize=None)
def tool(name):
    """Path of an LLVM tool: on PATH, else in `llvm-config --bindir` (the image only puts
    some LLVM 14 tools on PATH)."""
    found = shutil.which(name)
    if found:
        return found
    try:
        bindir = subprocess.run(["llvm-config", "--bindir"], stdout=subprocess.PIPE,
                                text=True, check=True).stdout.strip()
        path = os.path.join(bindir, name)
        if os.path.exists(path):
            return path
    except (OSError, subprocess.CalledProcessError):
        pass
    for suffix in ("-14",):
        found = shutil.which(name + suffix)
        if found:
            return found
    raise FileNotFoundError(name)
