#!/usr/bin/env bash
# Reproduce the project's results.
#
#   scripts/reproduce.sh          quick: tests, the demo and a pattern-only benchmark. No model
#                                 downloads, about two minutes.
#   scripts/reproduce.sh full     everything in docs/results.md: downloads the models (about 3.5 GB)
#                                 and benchmark data (about 1 GB), then runs the core pool
#                                 (about 90 minutes on an Apple M-series laptop; longer on CPU).
#
# The Llama Guard baseline is skipped unless a local Ollama is serving `llama-guard3:8b`.
set -euo pipefail
cd "$(dirname "$0")/.."
MODE="${1:-quick}"
PY="${PYTHON:-python3}"

if [ ! -x .venv/bin/python ]; then
  if command -v uv >/dev/null 2>&1; then uv venv --python 3.12 .venv; else "$PY" -m venv .venv; fi
fi
install() { if command -v uv >/dev/null 2>&1; then uv pip install -q -p .venv/bin/python "$@"; else .venv/bin/python -m pip install -q "$@"; fi; }
export PYTHONPATH=src   # an editable install is not always picked up on macOS; see the README

if [ "$MODE" = "quick" ]; then
  install -e ".[dev,server]"
  .venv/bin/python -m pytest -q
  .venv/bin/python -m egress_eval.demo --policy patterns
  .venv/bin/python scripts/run_core.py --quick --out results/core_quick
  echo "Reports: results/core_quick/<guard>/report.md"
  exit 0
fi

install -e ".[dev,server,datasets,agentdojo,synthetic,models]"
.venv/bin/python -m spacy download en_core_web_lg
.venv/bin/python -m pytest -q
.venv/bin/python -m egress_eval.cli fetch                 # recorded AgentDojo and AgentLeak runs, pinned commits
GUARDS="noop regex redact_all presidio combined combined_credsweeper combined_presidio strict_without_presidio strict safe balanced"
if curl -s -m 3 "${EGRESS_OLLAMA_URL:-http://localhost:11434}/api/tags" | grep -q "llama-guard3"; then
  GUARDS="$GUARDS llama_guard"
else
  echo "Llama Guard baseline skipped (no local Ollama with llama-guard3:8b)."
fi
# shellcheck disable=SC2086
.venv/bin/python scripts/run_core.py --only $GUARDS
.venv/bin/python -m egress_eval.demo --policy secure
echo "Reports: results/core/<guard>/report.md   Compare with the recorded run in docs/results/"
