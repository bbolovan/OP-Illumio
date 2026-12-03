#!/usr/bin/env bash
# Launcher for py_scripts/async_traffic_report.py (macOS / Linux).
#
# Resolves the project root from this script's own location, so it works
# regardless of the caller's working directory. Override the interpreter
# with the PYTHON env var (e.g. point it at a project virtualenv):
#
#     PYTHON=/opt/illumio/venv/bin/python ./async_traffic_report.sh
#
# Examples:
#
#     ./async_traffic_report.sh
#     ./async_traffic_report.sh --days 7
#     ./async_traffic_report.sh --hours 6
#     ./async_traffic_report.sh --minutes 30
#     ./async_traffic_report.sh --start-date 2026-08-01 --end-date 2026-08-21
#     ./async_traffic_report.sh --app MyApp --env PROD --loc NYC
#     ./async_traffic_report.sh --src-app MyApp --src-env PROD --dst-loc NYC
#     ./async_traffic_report.sh --src-label role=Web --dst-label role=DB
#     ./async_traffic_report.sh --src-env Staging --src-exclude-app .CORESVC_OEM \
#         --dst-loc DC12 --dst-exclude-env Staging --service ICMP --exclude-service IGMP
#     ./async_traffic_report.sh --days 90 --loc L_GBR-ETF-LAB
#     (first window is 1 minute; later windows are sized from that density.
#      a window that hits max-results is halved and retried)
#
# Cron example (daily at 06:15 local time):
#
#     15 6 * * *  /path/to/repo/execute/async_traffic_report/async_traffic_report.sh \
#                  >> /var/log/illumio_async_traffic_report.log 2>&1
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
TARGET="$PROJECT_ROOT/py_scripts/async_traffic_report.py"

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
