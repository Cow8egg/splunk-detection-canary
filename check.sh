#!/usr/bin/env bash
# Usage: bash check.sh after installing the hash-locked development dependencies.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
export MYPY_CACHE_DIR="$scratch/mypy" RUFF_CACHE_DIR="$scratch/ruff"
bash -n lab/run.sh
ruff format --check canary tests lab
ruff check canary tests lab
mypy canary lab
python3 -m unittest discover -s tests -v
python3 -m canary demo | diff -u evidence/replay.json -
