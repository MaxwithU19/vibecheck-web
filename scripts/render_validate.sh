#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

if command -v render >/dev/null 2>&1; then
  render blueprints validate render.yaml
else
  echo "note: Render CLI not installed; using the local schema validator" >&2
fi

exec python3 scripts/render_validate.py "$@"
