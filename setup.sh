#!/usr/bin/env bash
set -euo pipefail
echo "[setup] installing Python deps..."
python -m pip install --quiet -e ".[dev]" || true
python -m pip install --quiet flask markupsafe pyyaml rich httpx pytest typer || true
echo "[setup] done"
