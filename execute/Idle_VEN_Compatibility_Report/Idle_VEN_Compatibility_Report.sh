#!/usr/bin/env bash
# Launcher for py_scripts/Idle_VEN_Compatibility_Report.py (macOS / Linux).
#
# Resolves the project root from this script's own location, so it works
# regardless of the caller's working directory. Override the interpreter
# with the PYTHON env var (e.g. point it at a project virtualenv):
#
#     PYTHON=/opt/illumio/venv/bin/python ./Idle_VEN_Compatibility_Report.sh
#
# Optional filters (forwarded to the Python script):
#
#     ./Idle_VEN_Compatibility_Report.sh --created-after 01-07-2026
#     ./Idle_VEN_Compatibility_Report.sh --created-before 31-07-2026
#     ./Idle_VEN_Compatibility_Report.sh --created-after 01-07-2026 --created-before 31-07-2026
#     ./Idle_VEN_Compatibility_Report.sh --include-list /path/to/include.csv
#     ./Idle_VEN_Compatibility_Report.sh --exclude-list /path/to/exclude.csv
#     ./Idle_VEN_Compatibility_Report.sh --workers 8
#     ./Idle_VEN_Compatibility_Report.sh --reuse-workloads
#     ./Idle_VEN_Compatibility_Report.sh --previous-report /path/to/previous.csv
#     ./Idle_VEN_Compatibility_Report.sh --sync-timeout 120
#     ./Idle_VEN_Compatibility_Report.sh --async-timeout 1800
#     ./Idle_VEN_Compatibility_Report.sh --non-green-generate-ven-support-bundle
#
# Cron example:
#
#     0 7 * * *  /path/to/repo/execute/Idle_VEN_Compatibility_Report/Idle_VEN_Compatibility_Report.sh \
#                  >> /var/log/illumio_idle_ven_compat.log 2>&1

set -euo pipefail

SOURCE="${BASH_SOURCE[0]}"
while [ -L "$SOURCE" ]; do
    DIR=$(cd -P "$(dirname "$SOURCE")" && pwd)
    SOURCE=$(readlink "$SOURCE")
    [[ $SOURCE != /* ]] && SOURCE="$DIR/$SOURCE"
done
SCRIPT_DIR=$(cd -P "$(dirname "$SOURCE")" && pwd)

PROJECT_ROOT=$(cd -P "$SCRIPT_DIR/../.." && pwd)
TARGET="$PROJECT_ROOT/py_scripts/Idle_VEN_Compatibility_Report.py"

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
