#!/usr/bin/env sh
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
HOST=${HOST:-127.0.0.1}
PORT=${PORT:-18080}
STORE=${STORE:-/tmp/pam-pagination-regression-store.json}
DATASET=${DATASET:-"$ROOT_DIR/examples/pagination_fixture_data.json"}
NEXT_CONFIG=${NEXT_CONFIG:-"$ROOT_DIR/examples/importer_http_json_next_page_fixture.sample.json"}
PAGE_SIZE_CONFIG=${PAGE_SIZE_CONFIG:-"$ROOT_DIR/examples/importer_http_json_page_size_fixture.sample.json"}
PYTHON_BIN=${PYTHON_BIN:-python3}

$PYTHON_BIN -m proxy_asset_manager.cli \
  --store "$STORE" \
  import assets regression \
  --host "$HOST" \
  --port "$PORT" \
  --dataset "$DATASET" \
  --next-config "$NEXT_CONFIG" \
  --page-size-config "$PAGE_SIZE_CONFIG"
