"""Turn the release workflow's per-version toggles into cibuildwheel CIBW_BUILD selectors.

Usage: select-wheels.py <linux|win|mac>   (the workflow inputs arrive as JSON in $INPUTS)

Writes two step outputs: `modern` (CPython 3.9+, built with cibuildwheel 4 and pybind11 3.1) and
`legacy` (CPython 3.8, built with cibuildwheel 3.2.1 and pybind11 3.0). Either is empty when nothing is
selected for it, and the workflow then skips that group of steps.
"""
import json
import os
import sys

prefix = sys.argv[1]
inputs = json.loads(os.environ["INPUTS"])
versions = ["3.8", "3.9", "3.10", "3.11", "3.12", "3.13", "3.14", "3.15"]
if f"{prefix}_versions" in inputs:   # one space-separated list (macOS; the workflow is out of input slots)
    wanted = inputs[f"{prefix}_versions"].replace(",", " ").split()
    unknown = [v for v in wanted if v not in versions]
    if unknown:
        sys.exit(f"::error::unknown CPython version(s) {unknown}; use any of {versions}")
    chosen = [v for v in versions if v in wanted]
else:
    chosen = [v for v in versions if inputs.get(f"{prefix}_py{v.replace('.', '')}") in (True, "true")]
tags = [f"cp{v.replace('.', '')}-*" for v in chosen]
modern = " ".join(t for t in tags if t != "cp38-*")
legacy = "cp38-*" if "cp38-*" in tags else ""
print(f"{prefix}: CPython {', '.join(chosen) or 'none selected'}")
with open(os.environ["GITHUB_OUTPUT"], "a") as f:
    f.write(f"modern={modern}\nlegacy={legacy}\n")
