#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Scrub host Python / Pixi / library overrides so the isolated plugin env runs cleanly.
unset PYTHONHOME VIRTUAL_ENV LD_LIBRARY_PATH DYLD_LIBRARY_PATH SSL_CERT_FILE REQUESTS_CA_BUNDLE
for name in $(compgen -v PIXI_ 2>/dev/null || true); do
  if [[ "$name" =~ ^PIXI_[A-Za-z0-9_]*$ ]]; then
    unset "$name"
  fi
done

export PYTHONPATH="$ROOT_DIR/src"
export PYTHONUNBUFFERED=1

if [[ -n "${AZO_WEB_SEARCH_PYTHON:-}" ]]; then
  exec "$AZO_WEB_SEARCH_PYTHON" -u -m azo_web_search.ipc_driver
fi

LOCAL_ENV="$ROOT_DIR/.pixi/envs/default"
LOCAL_PY="$LOCAL_ENV/bin/python"
if [[ -x "$LOCAL_PY" ]]; then
  export CONDA_PREFIX="$LOCAL_ENV"
  export PATH="$LOCAL_ENV/bin:${PATH:-}"
  exec "$LOCAL_PY" -u -m azo_web_search.ipc_driver
fi

exec pixi run --manifest-path "$ROOT_DIR/pixi.toml" ipc-driver
