#!/usr/bin/env bash
# Launcher for py_scripts/Workload_Export.py (macOS / Linux).
#
# Resolves the project root from this script's own location, so it works
# regardless of the caller's working directory. Override the interpreter
# with the PYTHON env var:
#
#     PYTHON=/opt/illumio/venv/bin/python ./Workload_Export.sh
#
# Examples:
#
#     ./Workload_Export.sh
#     ./Workload_Export.sh --limit 500
#     ./Workload_Export.sh --reuse-workloads --reuse-labels
#
# Cron example:
#
#     0 6 * * *  /path/to/repo/execute/Workload_Export/Workload_Export.sh \
#                  >> /var/log/illumio_workload_export.log 2>&1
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

PROJECT_ROOT=$(cd -P "$SCRIPT_DIR/../.." && pwd)
TARGET="$PROJECT_ROOT/py_scripts/Workload_Export.py"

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
