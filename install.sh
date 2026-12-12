#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="${SCRIPT_DIR}/deauther.py"
DEST="/usr/local/bin/deauther"
SRC_CONFIG="${SCRIPT_DIR}/deauther.ini"
DEST_CONFIG="${DEST}.ini"

for source in "$SRC" "$SRC_CONFIG"; do
  if [[ ! -f "$source" ]]; then
    echo "Error: ${source} not found." >&2
    exit 1
  fi
done

run_root() {
  if [[ $EUID -ne 0 ]]; then
    sudo "$@"
  else
    "$@"
  fi
}

run_root install -m 755 "$SRC" "$DEST"
echo "Installed to ${DEST}"
if [[ -f "$DEST_CONFIG" ]]; then
  echo "Kept existing settings at ${DEST_CONFIG}"
else
  run_root install -m 644 "$SRC_CONFIG" "$DEST_CONFIG"
  echo "Installed settings to ${DEST_CONFIG}"
fi
