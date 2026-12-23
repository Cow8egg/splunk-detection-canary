#!/usr/bin/env bash
# Usage: bash ci/audit.sh from a clean checkout. Linux amd64 CI or local Trivy.
set -euo pipefail
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
trap 'exit 130' INT TERM
if [[ -n ${CI:-} || ! -x $(command -v trivy || true) ]]; then
  [[ $(uname -sm) == 'Linux x86_64' ]] || { echo 'Install Trivy 0.77.0 locally.' >&2; exit 2; }
  curl -fsSL --max-time 180 --retry 2 https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz -o "$scratch/tool.tgz"
  echo "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6  $scratch/tool.tgz" | sha256sum -c -
  tar -xzf "$scratch/tool.tgz" -C "$scratch" trivy
  export PATH="$scratch:$PATH"
fi
trivy fs --scanners vuln,misconfig --include-dev-deps --severity HIGH,CRITICAL --exit-code 1 .
# The runtime uses the standard library. Check all pinned development tools as well.
# Trivy identifies pip files by basename, so give the lock its canonical filename.
cp requirements-dev.txt "$scratch/requirements.txt"
trivy fs --scanners vuln --include-dev-deps --severity HIGH,CRITICAL --exit-code 1 \
  --list-all-pkgs --format json --output "$scratch/tools.json" "$scratch"
python3 - "$scratch" <<'PYTHON'
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
records = json.loads((root / "tools.json").read_text())["Results"]
found = {p["Name"] for row in records for p in row.get("Packages", [])}
locked = {line.split("==")[0] for line in (root / "requirements.txt").read_text().splitlines()
          if "==" in line and not line.startswith(("#", " "))}
if not locked or locked - found:
    raise SystemExit("Incomplete development dependency inventory")
print("Checked development packages:", len(locked))
PYTHON
