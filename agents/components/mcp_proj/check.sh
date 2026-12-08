#!/usr/bin/env bash
# check.sh — one-shot verification for the proj-tools MCP server package.
#
# Runs: uv sync (install/sync the venv) -> ruff (lint) -> pyright (types)
#       -> pytest (unit tests).
#
# Python is managed by uv (see .python-version + pyproject.toml), and
# dependencies resolve from the public index.
#
# Exit non-zero if any step fails or emits warnings. Run from the project
# root:
#   ./check.sh
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$script_dir"

echo "==> uv sync"
uv sync

echo "==> ruff (lint)"
uv run ruff check .

echo "==> pyright (type check)"
# --warnings: exit non-zero on warnings, not just errors.
uv run pyright --warnings

echo "==> pytest (unit tests)"
uv run pytest -q

echo "==> all checks passed"
