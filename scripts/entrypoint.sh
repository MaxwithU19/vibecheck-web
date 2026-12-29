#!/usr/bin/env bash
set -euo pipefail

# Render exposes the public service URL as RENDER_EXTERNAL_URL. Derive the
# origins when they were not set explicitly so a first deploy is one-click.
if [[ -z "${PRIMARY_ORIGIN:-}" && -n "${RENDER_EXTERNAL_URL:-}" ]]; then
  export PRIMARY_ORIGIN="${RENDER_EXTERNAL_URL}"
fi
if [[ -z "${MCP_ALLOWED_ORIGINS:-}" && -n "${PRIMARY_ORIGIN:-}" ]]; then
  export MCP_ALLOWED_ORIGINS="${PRIMARY_ORIGIN}"
fi

command_name="${1:-web}"
if [[ $# -gt 0 ]]; then
  shift
fi

case "${command_name}" in
  web)
    exec uvicorn app.main:app \
      --host 0.0.0.0 \
      --port "${PORT:-8000}" \
      "$@"
    ;;
  worker)
    exec taskiq worker app.worker.main:broker \
      --workers "${WORKER_CONCURRENCY:-2}" \
      --log-level "${LOG_LEVEL:-INFO}" \
      "$@"
    ;;
  cleanup)
    exec python -m app.cleanup "$@"
    ;;
  migrate)
    exec alembic upgrade head "$@"
    ;;
  *)
    exec "${command_name}" "$@"
    ;;
esac
