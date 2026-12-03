#!/usr/bin/env bash
# Start OP Illumio (macOS / Linux).
#
# Resolves the project root from this script's own location, so it works
# regardless of the caller's working directory. Override the interpreter
# with the PYTHON env var (for example a project virtualenv):
#
#     PYTHON=/opt/illumio/venv/bin/python ./OP-ILLUMIO-START.sh
#
# Examples:
#
#     ./OP-ILLUMIO-START.sh
#     ./OP-ILLUMIO-START.sh --title "PCE reporting (lab)"
#
# Exit codes:
#   0  -- success
#   1  -- Python script failed
#   2  -- target .py not found
#   3  -- configured interpreter not on PATH

set -euo pipefail

SOURCE="${BASH_SOURCE[0]}"
while [ -L "$SOURCE" ]; do
    DIR=$(cd -P "$(dirname "$SOURCE")" && pwd)
    SOURCE=$(readlink "$SOURCE")
    [[ $SOURCE != /* ]] && SOURCE="$DIR/$SOURCE"
done
SCRIPT_DIR=$(cd -P "$(dirname "$SOURCE")" && pwd)

PROJECT_ROOT="$SCRIPT_DIR"
TARGET="$PROJECT_ROOT/py_scripts/script_runner_ui.py"

if [ ! -f "$TARGET" ]; then
    echo "ERROR: target script not found: $TARGET" >&2
    exit 2
fi

PYTHON="${PYTHON:-python3}"
if ! command -v "$PYTHON" >/dev/null 2>&1; then
    echo "ERROR: interpreter '$PYTHON' not on PATH (set PYTHON=/abs/path/to/python)" >&2
    exit 3
fi

exec "$PYTHON" "$TARGET" "$@"
