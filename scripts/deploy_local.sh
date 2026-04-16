#!/usr/bin/env sh
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
VENV_DIR=${VENV_DIR:-"$ROOT_DIR/.venv"}
PYTHON_BIN=${PYTHON_BIN:-python3}
STORE_PATH=${STORE_PATH:-"$ROOT_DIR/data/assets.json"}
INSTALL_MMDB=${INSTALL_MMDB:-0}
RUN_SMOKE_TEST=${RUN_SMOKE_TEST:-0}
UPGRADE_PIP=${UPGRADE_PIP:-1}

printf '==> project root: %s\n' "$ROOT_DIR"
printf '==> python: %s\n' "$PYTHON_BIN"
printf '==> venv: %s\n' "$VENV_DIR"
printf '==> store: %s\n' "$STORE_PATH"

if [ ! -d "$VENV_DIR" ]; then
  printf '==> creating virtualenv\n'
  "$PYTHON_BIN" -m venv "$VENV_DIR"
fi

# shellcheck disable=SC1090
. "$VENV_DIR/bin/activate"

if [ "$UPGRADE_PIP" = "1" ]; then
  printf '==> upgrading pip\n'
  pip install -U pip
fi

printf '==> installing project\n'
pip install -e "$ROOT_DIR"

if [ "$INSTALL_MMDB" = "1" ]; then
  printf '==> installing mmdb extra\n'
  pip install -e "$ROOT_DIR[mmdb]"
fi

printf '==> preparing data dir\n'
mkdir -p "$(dirname -- "$STORE_PATH")"

printf '==> cli smoke help\n'
python -m proxy_asset_manager.cli --help >/dev/null

if [ "$RUN_SMOKE_TEST" = "1" ]; then
  printf '==> running smoke self-test\n'
  python -m proxy_asset_manager.cli --store "$STORE_PATH" self-test --level smoke
else
  printf '==> skip smoke self-test (set RUN_SMOKE_TEST=1 to enable)\n'
fi

printf '\nDeployment finished.\n'
printf 'Activate env: source %s/bin/activate\n' "$VENV_DIR"
printf 'Example: pam --store %s analyze target 120.209.18.162 --label smoke\n' "$STORE_PATH"
