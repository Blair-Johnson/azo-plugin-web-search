#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

resolve_sdk_patch_config() {
  if [[ -n "${AZO_PLUGIN_SDK:-}" && -f "${AZO_PLUGIN_SDK}/Cargo.toml" ]]; then
    local escaped="${AZO_PLUGIN_SDK//\\/\\\\}"
    escaped="${escaped//\"/\\\"}"
    printf 'patch.crates-io.azo-plugin-sdk.path="%s"\n' "$escaped"
    return 0
  fi
  if command -v azo-plugin >/dev/null 2>&1; then
    local cfg
    if cfg="$(azo-plugin sdk-path --cargo-config 2>/dev/null)" && [[ -n "$cfg" ]]; then
      printf '%s\n' "$cfg"
      return 0
    fi
  fi
  local data_home="${XDG_DATA_HOME:-$HOME/.local/share}"
  local azo_home="${AZO_HOME:-$data_home/azo-rs}"
  local cand
  for cand in \
    "$azo_home/sdk/azo-plugin-sdk" \
    "$azo_home/src/azo-rs/sdk/azo-plugin-sdk" \
    "$ROOT_DIR/../azo-rs/sdk/azo-plugin-sdk"; do
    if [[ -f "$cand/Cargo.toml" ]]; then
      local abs_cand
      abs_cand="$(cd "$cand" && pwd -P)"
      local escaped="${abs_cand//\\/\\\\}"
      escaped="${escaped//\"/\\\"}"
      printf 'patch.crates-io.azo-plugin-sdk.path="%s"\n' "$escaped"
      return 0
    fi
  done
  return 1
}

CARGO_SDK_ARGS=()
if SDK_PATCH_CFG="$(resolve_sdk_patch_config)"; then
  CARGO_SDK_ARGS=(--config "$SDK_PATCH_CFG")
fi

echo "==> Building web_search_wasm (wasm32-unknown-unknown --release)..."
cargo build \
  --manifest-path "$ROOT_DIR/Cargo.toml" \
  "${CARGO_SDK_ARGS[@]}" \
  -p web_search_wasm \
  --target wasm32-unknown-unknown \
  --release

cp "$ROOT_DIR/target/wasm32-unknown-unknown/release/web_search_wasm.wasm" \
   "$ROOT_DIR/web_search.wasm"

chmod +x "$ROOT_DIR/scripts/run-driver.sh"

echo "==> Built artifact:"
ls -lh "$ROOT_DIR/web_search.wasm"
