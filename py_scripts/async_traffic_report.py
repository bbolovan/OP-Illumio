"""Async Explorer traffic report.

POSTs ``traffic_flows/async_queries``, waits for the job to complete, and
writes the downloaded flows as JSON and CSV.

When ``max-results`` is greater than 0, the range is walked in windows.
Dynamic query mode starts at 1 hour. The flow count in that slice sizes the
next duration so the next query aims at 85% of the cap. If a window
returns at or over the cap it is halved and retried, never below
``--minimum-window`` (default 1 minute). An empty or thin slice grows
toward that 85% target. ``--long-query`` does not change that start size;
it only sets a maximum window (``--long-query-window`` days, 7 when
omitted) that Dynamic query mode will not grow past.
A PCE status of ``killed`` also halves the window and retries it. That smaller size is then kept for
every later window in the run. Each good window updates that percentage
so the next query fills close to the cap, unless a killed query has
already fixed the size. Windows do not share a second: the next one
starts immediately after the previous inclusive end. A flow is kept only
in the window where it was first detected, so the same long-lived record
is not counted twice. ``max-results`` 0 sends no cap to the PCE and does
not split, unless the PCE kills that query: then the range is halved and
walked.

``--parallel-queries`` defaults to 1. A higher value runs that many
windows at the same time. Each successful window is written under
``json/windows/`` as soon as it finishes, so the pieces can be combined
later if the run stops.

``--long-query`` caps Dynamic query windows at ``--long-query-window``
days (7 when omitted). The first window is still 1 hour. A window that
hits ``max-results`` is halved until it fits, then the next window starts.
A custom query payload that has start and end dates is split the same way.
A payload with no time range is posted once.

Default window is the last 15 minutes (UTC). Default policy filter is
``allowed``, ``potentially_blocked``, ``blocked``, and ``unknown``.
The CSV uses the IP lists returned on each flow, joined with ``"; "``,
which is what Explorer writes in Source IPList and Destination IPList.
Bytes In and Bytes Out are whole bytes, so the columns can be summed.
Bytes in (MB) and Bytes out (MB) are those same amounts in megabytes.
A value already written as KB, MB, GB, TB, or PB is converted to bytes.

Usage::

    python py_scripts/async_traffic_report.py
    python py_scripts/async_traffic_report.py --days 7
    python py_scripts/async_traffic_report.py --hours 6
    python py_scripts/async_traffic_report.py --minutes 30
    python py_scripts/async_traffic_report.py --days 1 --hours 12
    python py_scripts/async_traffic_report.py --start-date 2026-08-01 --end-date 2026-08-21
    python py_scripts/async_traffic_report.py --app MyApp --env PROD --loc NYC
    python py_scripts/async_traffic_report.py --src-app MyApp --src-env PROD --dst-loc NYC
    python py_scripts/async_traffic_report.py --src-label role=Web --dst-label role=DB
    python py_scripts/async_traffic_report.py --src-env Staging --src-exclude-app .CORESVC_OEM --dst-loc DC12 --dst-exclude-env Staging --service ICMP --exclude-service IGMP
    python py_scripts/async_traffic_report.py --label app=MyApp --label env=PROD --label loc=NYC
    python py_scripts/async_traffic_report.py --payload-file query.json
    python py_scripts/async_traffic_report.py --payload-file query.json --payload-file-2 query2.json
    python py_scripts/async_traffic_report.py --max-results 10000
    python py_scripts/async_traffic_report.py --sync-timeout 90 --async-timeout 1800 --download-timeout 1200
    python py_scripts/async_traffic_report.py --cleanup-temp

    ./execute/async_traffic_report/async_traffic_report.sh
    execute\\async_traffic_report\\async_traffic_report.bat

Output::

    results/async_traffic_report/
      json/traffic_query_YYYYMMDD_HHMMSS_<pid>.json  (final; after any splits)
      json/windows/<name>_<stamp>_<pid>/<start>_<end>.json  (each window)
      csv/traffic_query_YYYYMMDD_HHMMSS_<pid>.csv    (final; Explorer layout)
      json/ip_lists_YYYYMMDD_HHMMSS_<pid>.json       (intermediate)
      json/labels_YYYYMMDD_HHMMSS_<pid>.json  (intermediate; label filters only)

Every filename carries the run's timestamp + pid so concurrent runs cannot
read or overwrite each other's data. Each JSON name keeps only the two
newest copies automatically; CSV files are not trimmed. Window JSON files
under ``json/windows/`` are kept so they can be combined later.
``--cleanup-temp`` still deletes the intermediate JSON files this run
downloaded once the report is written.
"""

import argparse
import copy
import csv
import ipaddress
import json
import math
import os
import sys
import threading
from datetime import datetime, timedelta, timezone

import urllib3

sys.path.insert(
    0,
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
)

from core_py.run_progress import RunProgress
from core_py.functions import (
    RUN_TOKEN,
    TrafficQueryCancelled,
    TrafficQueryKilled,
    add_cleanup_arguments,
    add_timeout_arguments,
    authenticate_and_get_tokens,
    cleanup_tracked_temp_files,
    getAPI,
    getAllIPListsAPI,
    getAllLabelGroupsASyncAPI,
    getAllLabelsASyncAPI,
    getAllWorkloadsASyncAPI,
    getLabelhref,
    get_credentials_and_config,
    get_results_dir,
    http_retry_attempts,
    log,
    parse_async_collection,
    runTrafficQueryASyncAPI,
    run_unique_path,
    track_temp_file,
    use_http_retry_attempts,
    use_http_status_callback,
    use_log_label,
    use_query_window,
)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

RESULTS_DIR = get_results_dir(__file__)
JSON_DIR = os.path.join(RESULTS_DIR, "json")
CSV_DIR = os.path.join(RESULTS_DIR, "csv")
os.makedirs(JSON_DIR, exist_ok=True)
os.makedirs(CSV_DIR, exist_ok=True)

DEFAULT_POLICY_DECISIONS = (
    "allowed",
    "potentially_blocked",
    "blocked",
    "unknown",
)
VALID_POLICY_DECISIONS = frozenset(
    ("allowed", "potentially_blocked", "blocked", "unknown")
)

# Explorer CSV: one ``Source {Display}`` / ``Destination {Display}`` column
# per label type. Keys and display names both come from the PCE
# label-dimensions response, plus any key present on a flow.

IANA_PROTOCOLS = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
}
PROTO_BY_NAME = {name.lower(): number for number, name in IANA_PROTOCOLS.items()}
# Explorer's reported-decision labels, in the same order as the API values
# allowed, potentially_blocked, blocked, unknown.
POLICY_DECISION_UI = {
    "allowed": "Allowed",
    "potentially_blocked": "No Rule",
    "blocked": "Denied by No Rule",
    "unknown": "Unknown",
}
# Smallest window we will query or split to. Explorer timestamps are
# second-resolution and flows have a timestamp_range, so sub-minute
# slices still return the same overlapping set and just crawl second
# by second.
MIN_SPLIT_SECONDS = 60
# Dynamic query mode: first window when walking a range with max_results > 0.
PROBE_SECONDS = 60 * 60
# After a good (non-truncated) window, size the next one to this fraction
# of max_results. A thin window grows toward this; a full window is halved.
TARGET_FILL_RATIO = 0.85
# Maximum query window duration when --long-query-window is left empty.
DEFAULT_LONG_QUERY_WINDOW_DAYS = 7
# Used when --max-results is left unset, including a pasted payload with a
# maximum query window duration set.
DEFAULT_MAX_RESULTS = 200000
# Transient connection failures and timeouts on one API call.
DEFAULT_API_CALL_ATTEMPTS = 50

# A selected label-group value is ``group:<name>`` on that group's key.
# An IP list value is ``iplist:<name>``. Include: same key is OR, different
# keys are AND. IP lists are one kind, so several lists are OR and a list
# is AND-ed with label keys. A workload hostname is its own kind: several
# hostnames are OR, and a hostname is AND-ed with labels. The suggestion
# shows managed or unmanaged. An IPv4 address or CIDR is its own alternative:
# it is OR with the label, IP list, and workload combination. No mask is
# /32. Exclude drops a flow that has any listed label, IP list, workload,
# or address.
LABEL_GROUP_PREFIX = "group:"
IP_LIST_PREFIX = "iplist:"
IP_LIST_FILTER_KEY = "__ip_list__"
WORKLOAD_PREFIX = "workload:"
WORKLOAD_FILTER_KEY = "__workload__"
IP_ADDRESS_FILTER_KEY = "__ip_address__"


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Run an Illumio Explorer async traffic query and save JSON + CSV."
    )
    parser.add_argument(
        "--start-date",
        help="Query start (YYYY-MM-DD or ISO-8601). "
        "Default: now minus --days/--hours/--minutes.",
    )
    parser.add_argument(
        "--end-date",
        help="Query end (YYYY-MM-DD or ISO-8601). Default: now (UTC). "
        "A date-only value is treated as end of that UTC day.",
    )
    parser.add_argument(
        "--days",
        type=int,
        default=None,
        help="Lookback window in days when --start-date is omitted "
        "(default: 0 with --minutes 15 if --hours and --minutes "
        "are also omitted).",
    )
    parser.add_argument(
        "--hours",
        type=int,
        default=None,
        help="Lookback window in hours when --start-date is omitted. "
        "Added to --days/--minutes when those are also set "
        "(e.g. --days 1 --hours 6 = 30 hours).",
    )
    parser.add_argument(
        "--minutes",
        type=int,
        default=None,
        help="Lookback window in minutes when --start-date is omitted. "
        "Added to --days/--hours when those are also set "
        "(e.g. --hours 1 --minutes 15 = 75 minutes).",
    )
    parser.add_argument(
        "--policy-decisions",
        default=",".join(DEFAULT_POLICY_DECISIONS),
        help="Comma-separated policy decisions to include "
        "(allowed, potentially_blocked, blocked, unknown). "
        "Default: allowed,potentially_blocked,blocked,unknown.",
    )
    parser.add_argument(
        "--include-allowed",
        action="store_true",
        help="Add 'allowed' to the policy-decision filter.",
    )
    parser.add_argument(
        "--max-results",
        type=int,
        default=DEFAULT_MAX_RESULTS,
        help="Maximum flows per PCE query (default: 200000). When > 0, "
        "Dynamic query mode starts at 1 hour and sizes later windows toward "
        "85%% of this cap. A truncated window is halved and retried, never "
        "below 1 minute. 0 disables splitting. With --long-query this "
        "value replaces max_results inside a custom query payload.",
    )
    parser.add_argument(
        "--long-query",
        action="store_true",
        help="Cap Dynamic query windows at --long-query-window days "
        "(default 7). The first window is still 1 hour. A custom query "
        "payload is split across its start and end the same way.",
    )
    parser.add_argument(
        "--long-query-window",
        default=None,
        help="Maximum Dynamic query window in days. Default: 7 when "
        "--long-query is on and this is left empty.",
    )
    parser.add_argument(
        "--query-name",
        default="async_traffic_report",
        help="Name stored on the PCE async query job.",
    )

    both = parser.add_argument_group(
        "both source and destination",
        "Applied to sources and destinations (Explorer include on both sides).",
    )
    both.add_argument(
        "--app",
        help="Application label value (key=app) on sources and destinations.",
    )
    both.add_argument(
        "--env",
        help="Environment label value (key=env) on sources and destinations.",
    )
    both.add_argument(
        "--loc",
        help="Location label value (key=loc) on sources and destinations.",
    )
    both.add_argument(
        "--label",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Extra label on sources and destinations (repeatable). "
        "Values on the same key are OR. Different keys are AND. "
        "Example: --label role=Web. A label group is group:NAME on its "
        "key, for example --label app=group:WebApps. Including a group "
        "matches any of its labels. Excluding it drops traffic that has "
        "any of those labels.",
    )
    both.add_argument(
        "--label-name",
        action="append",
        default=[],
        metavar="NAME",
        help="Label, label group, IP list, workload, or IPv4 address on "
        "sources and destinations. The key is found from the name. "
        "Matching is case sensitive. Several names on the same key are OR. "
        "Different keys are AND. An address with no mask is /32; a mask "
        "such as /24 is kept. An address is an alternative to the other "
        "selections. Repeatable. Example: Web or 10.1.2.0/24.",
    )

    source = parser.add_argument_group(
        "source only",
        "Applied only to sources (consumers). Combined with the both-sides flags.",
    )
    source.add_argument(
        "--src-app",
        help="Application label value (key=app) on sources only.",
    )
    source.add_argument(
        "--src-env",
        help="Environment label value (key=env) on sources only.",
    )
    source.add_argument(
        "--src-loc",
        help="Location label value (key=loc) on sources only.",
    )
    source.add_argument(
        "--src-label",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Extra source-only include label (repeatable). Example: --src-label role=Web",
    )
    source.add_argument(
        "--src-label-name",
        action="append",
        default=[],
        metavar="NAME",
        help="Label, label group, IP list, workload, or IPv4 address on "
        "sources only. The key is found from the name. Matching is case "
        "sensitive. Several names on the same key are OR. Different keys "
        "are AND. An address with no mask is /32. Repeatable.",
    )
    source.add_argument(
        "--src-exclude-app",
        help="Exclude this application (key=app) from sources (Source is not).",
    )
    source.add_argument(
        "--src-exclude-env",
        help="Exclude this environment (key=env) from sources (Source is not).",
    )
    source.add_argument(
        "--src-exclude-loc",
        help="Exclude this location (key=loc) from sources (Source is not).",
    )
    source.add_argument(
        "--src-exclude-label",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Extra source exclude label (repeatable). Example: --src-exclude-label role=Web",
    )
    source.add_argument(
        "--src-exclude-name",
        action="append",
        default=[],
        metavar="NAME",
        help="Label, label group, IP list, workload, or IPv4 address to "
        "exclude from sources. Matching is case sensitive. Traffic that "
        "matches any of them is dropped. An address with no mask is /32. "
        "Repeatable.",
    )

    dest = parser.add_argument_group(
        "destination only",
        "Applied only to destinations (providers). Combined with the both-sides flags.",
    )
    dest.add_argument(
        "--dst-app",
        help="Application label value (key=app) on destinations only.",
    )
    dest.add_argument(
        "--dst-env",
        help="Environment label value (key=env) on destinations only.",
    )
    dest.add_argument(
        "--dst-loc",
        help="Location label value (key=loc) on destinations only.",
    )
    dest.add_argument(
        "--dst-label",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Extra destination-only include label (repeatable). Example: --dst-label role=DB",
    )
    dest.add_argument(
        "--dst-label-name",
        action="append",
        default=[],
        metavar="NAME",
        help="Label, label group, IP list, workload, or IPv4 address on "
        "destinations only. The key is found from the name. Matching is "
        "case sensitive. Several names on the same key are OR. Different "
        "keys are AND. An address with no mask is /32. Repeatable.",
    )
    dest.add_argument(
        "--dst-exclude-app",
        help="Exclude this application (key=app) from destinations (Destination is not).",
    )
    dest.add_argument(
        "--dst-exclude-env",
        help="Exclude this environment (key=env) from destinations (Destination is not).",
    )
    dest.add_argument(
        "--dst-exclude-loc",
        help="Exclude this location (key=loc) from destinations (Destination is not).",
    )
    dest.add_argument(
        "--dst-exclude-label",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Extra destination exclude label (repeatable). Example: --dst-exclude-label role=DB",
    )
    dest.add_argument(
        "--dst-exclude-name",
        action="append",
        default=[],
        metavar="NAME",
        help="Label, label group, IP list, workload, or IPv4 address to "
        "exclude from destinations. Matching is case sensitive. Traffic "
        "that matches any of them is dropped. An address with no mask is "
        "/32. Repeatable.",
    )

    services = parser.add_argument_group(
        "services",
        "Explorer Service / Service is not. Repeatable. "
        "Examples: ICMP, IGMP, 443/TCP, 8080-8090/UDP, process:sshd.",
    )
    services.add_argument(
        "--service",
        "--include-service",
        action="append",
        default=[],
        dest="service",
        metavar="SPEC",
        help="Include this service (repeatable). Protocol name (ICMP, TCP), "
        "port/proto (443/TCP), port range (8080-8090/TCP), process:NAME, "
        "or windows_service:NAME. A service name or process name is matched "
        "case-sensitively.",
    )
    services.add_argument(
        "--exclude-service",
        action="append",
        default=[],
        metavar="SPEC",
        help="Exclude this service (repeatable). Same forms as --service, "
        "including a service name or process name.",
    )

    parser.add_argument(
        "--payload-file",
        help="POST this Explorer query JSON. Filters, dates, and services "
        "on the command line are not applied. Timeouts still apply. "
        "Dynamic query mode still splits a payload that has start and end. "
        "--long-query caps those windows at --long-query-window days.",
    )
    parser.add_argument(
        "--payload-file-2",
        default="",
        help="Optional second Explorer query JSON. When this is set with "
        "--payload-file, both queries run at the same time. Their query "
        "names are made different. The first result file name starts with "
        "query1_ and the second with query2_.",
    )
    parser.add_argument(
        "--query-op",
        choices=("and", "or"),
        default=None,
        help="sources_destinations_query_op. Default: 'or' when source and "
        "destination filters are the same (a flow matches if either side "
        "has the labels); 'and' when they differ (source filters AND "
        "destination filters). Ignored for an unfiltered query.",
    )
    add_timeout_arguments(parser)
    parser.add_argument(
        "--api-calls-attempts",
        type=parse_api_call_attempts,
        default=DEFAULT_API_CALL_ATTEMPTS,
        metavar="N",
        dest="api_calls_attempts",
        help=(
            "How many times each API call is tried after a connection "
            "error or timeout. Default: %(default)s. The wait doubles "
            "between attempts."
        ),
    )
    parser.add_argument(
        "--parallel-queries",
        type=parse_parallel_queries,
        default=1,
        metavar="N",
        dest="parallel_queries",
        help=(
            "How many traffic query windows to run at the same time. "
            "Default: %(default)s. 1 runs one window after another."
        ),
    )
    parser.add_argument(
        "--minimum-window",
        type=parse_minimum_window,
        default="1m",
        metavar="DURATION",
        dest="minimum_window",
        help=(
            "Smallest traffic query window. The window never goes below "
            "this. Default: 1m. Examples: 30s, 15m, 1h, 1d."
        ),
    )
    add_cleanup_arguments(parser)
    args = parser.parse_args(argv)
    if isinstance(args.minimum_window, str):
        args.minimum_window = parse_minimum_window(args.minimum_window)
    return args


def parse_parallel_queries(value):
    """Argparse type: how many traffic windows may run at once."""
    try:
        count = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(
            "invalid parallel-queries {!r}; expected a whole number".format(value)
        )
    if count < 1:
        raise argparse.ArgumentTypeError("parallel-queries must be at least 1")
    return count


def parse_minimum_window(value):
    """Argparse type: smallest window, as 30s, 15m, 1h, or 1d.

    A bare number is minutes. The result is seconds.
    """
    raw = str(value).strip().lower().replace(" ", "")
    number = ""
    unit = ""
    for character in raw:
        if character.isdigit() or character == ".":
            if unit:
                number = ""
                break
            number += character
        else:
            unit += character
    try:
        amount = float(number)
    except ValueError:
        amount = 0
    scale = {
        "s": 1.0,
        "sec": 1.0,
        "secs": 1.0,
        "second": 1.0,
        "seconds": 1.0,
        "m": 60.0,
        "min": 60.0,
        "mins": 60.0,
        "minute": 60.0,
        "minutes": 60.0,
        "h": 3600.0,
        "hr": 3600.0,
        "hrs": 3600.0,
        "hour": 3600.0,
        "hours": 3600.0,
        "d": 86400.0,
        "day": 86400.0,
        "days": 86400.0,
    }.get(unit or "m")
    seconds = amount * scale if scale else 0
    if amount <= 0 or seconds < 1:
        raise argparse.ArgumentTypeError(
            "invalid minimum-window {!r}; use 30s, 15m, 1h, or 1d".format(value)
        )
    return seconds


def parse_api_call_attempts(value):
    """Argparse type: how many times one API call may be tried."""
    try:
        count = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(
            "invalid api-calls-attempts {!r}; expected a whole number".format(value)
        )
    if count < 1:
        raise argparse.ArgumentTypeError("api-calls-attempts must be at least 1")
    return count


def parse_when(value, end_of_day=False):
    """Return an Illumio ISO-8601 UTC timestamp from YYYY-MM-DD or ISO input."""
    raw = value.strip()
    if len(raw) == 10 and raw[4] == "-" and raw[7] == "-":
        dt = datetime.strptime(raw, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        if end_of_day:
            dt = dt.replace(hour=23, minute=59, second=59)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    normalized = raw.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        raise SystemExit(
            "Invalid date {!r}. Use YYYY-MM-DD or ISO-8601.".format(value)
        )
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_policy_decisions(raw, include_allowed):
    decisions = []
    for tok in raw.split(","):
        name = tok.strip()
        if not name:
            continue
        if name not in VALID_POLICY_DECISIONS:
            raise SystemExit(
                "Unknown policy decision {!r}. Valid values: {}".format(
                    name, ", ".join(sorted(VALID_POLICY_DECISIONS))
                )
            )
        if name not in decisions:
            decisions.append(name)
    if include_allowed and "allowed" not in decisions:
        decisions.append("allowed")
    if not decisions:
        raise SystemExit("At least one policy decision is required.")
    return decisions


def parse_label_filters(app, env, loc, label_args):
    filters = []
    if app:
        filters.append(("app", app))
    if env:
        filters.append(("env", env))
    if loc:
        filters.append(("loc", loc))
    for item in label_args or []:
        if "=" not in item:
            raise SystemExit(
                "Invalid label {!r}. Expected KEY=VALUE.".format(item)
            )
        key, value = item.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key or not value:
            raise SystemExit(
                "Invalid label {!r}. Expected KEY=VALUE.".format(item)
            )
        filters.append((key, value))
    return filters


def parse_port_or_range(text):
    raw = text.strip()
    if "-" in raw:
        low, high = raw.split("-", 1)
        return int(low.strip()), int(high.strip())
    return int(raw), None


def parse_service_spec(token):
    """Turn a CLI service token into an Explorer services include/exclude object.

    Accepted forms::

        ICMP
        443/TCP
        TCP/443
        8080-8090/UDP
        process:sshd
        windows_service:Spooler
    """
    raw = (token or "").strip()
    if not raw:
        raise SystemExit("Empty service spec.")
    lower = raw.lower()

    if lower.startswith("process:") or lower.startswith("process_name:"):
        name = raw.split(":", 1)[1].strip()
        if not name:
            raise SystemExit("Invalid service {!r}. Expected process:NAME.".format(token))
        return {"process_name": name}
    if lower.startswith("windows_service:") or lower.startswith("service:"):
        name = raw.split(":", 1)[1].strip()
        if not name:
            raise SystemExit(
                "Invalid service {!r}. Expected windows_service:NAME.".format(token)
            )
        return {"windows_service_name": name}

    if "/" in raw:
        left, right = raw.split("/", 1)
        left, right = left.strip(), right.strip()
        if left.lower() in PROTO_BY_NAME:
            proto = PROTO_BY_NAME[left.lower()]
            port_text = right
        elif right.lower() in PROTO_BY_NAME:
            proto = PROTO_BY_NAME[right.lower()]
            port_text = left
        else:
            raise SystemExit(
                "Invalid service {!r}. Use ICMP, 443/TCP, or 8080-8090/UDP.".format(
                    token
                )
            )
        try:
            port, to_port = parse_port_or_range(port_text)
        except ValueError:
            raise SystemExit(
                "Invalid service port in {!r}. Use 443/TCP or 8080-8090/TCP.".format(
                    token
                )
            )
        spec = {"port": port, "proto": proto}
        if to_port is not None:
            spec["to_port"] = to_port
        return spec

    if lower in PROTO_BY_NAME:
        return {"proto": PROTO_BY_NAME[lower]}

    try:
        port, to_port = parse_port_or_range(raw)
    except ValueError:
        raise SystemExit(
            "Invalid service {!r}. Use ICMP, 443/TCP, 8080-8090/TCP, "
            "or process:sshd.".format(token)
        )
    spec = {"port": port}
    if to_port is not None:
        spec["to_port"] = to_port
    return spec


def parse_service_list(tokens):
    return [parse_service_spec(token) for token in (tokens or [])]


def service_token_is_spec(token):
    """True when the token is a port, protocol, or process spec, not a name."""
    raw = (token or "").strip()
    if not raw:
        return False
    lower = raw.lower()
    if lower.startswith(("process:", "process_name:", "windows_service:", "service:")):
        return True
    if "/" in raw or lower in PROTO_BY_NAME:
        return True
    try:
        parse_port_or_range(raw)
    except ValueError:
        return False
    return True


def format_service_port_spec(port_obj):
    """Format one ``service_ports`` entry as a CLI service token."""
    if not isinstance(port_obj, dict):
        return None
    try:
        proto_num = int(port_obj.get("proto"))
    except (TypeError, ValueError):
        return None
    if proto_num < 0:
        return None
    name = IANA_PROTOCOLS.get(proto_num, str(proto_num))
    port = port_obj.get("port")
    to_port = port_obj.get("to_port")
    if port is None and to_port is None:
        return name
    try:
        port_num = int(port)
    except (TypeError, ValueError):
        return None
    if to_port is not None:
        try:
            high = int(to_port)
        except (TypeError, ValueError):
            return None
        return "{}-{}/{}".format(port_num, high, name)
    return "{}/{}".format(port_num, name)


def _active_services(services):
    found = []
    for item in services or []:
        if not isinstance(item, dict) or item.get("deleted") or item.get("deleted_at"):
            continue
        if not (item.get("name") or "").strip():
            continue
        found.append(item)
    return found


def _service_spec_rows(service):
    """Return ``(kind, spec, process, windows)`` for one PCE service."""
    rows = []
    seen = set()

    def add(kind, spec, process="", windows=""):
        if not spec or spec in seen:
            return
        seen.add(spec)
        rows.append((kind, spec, process, windows))

    process = (service.get("process_name") or "").strip()
    if process:
        add("process", "process:{}".format(process), process=process)
    windows_name = (service.get("windows_service_name") or "").strip()
    if windows_name:
        add("windows_service", "windows_service:{}".format(windows_name), windows=windows_name)
    for win in service.get("windows_services") or []:
        if not isinstance(win, dict):
            continue
        svc_name = (win.get("service_name") or "").strip()
        proc = (win.get("process_name") or "").strip()
        if svc_name:
            add(
                "windows_service",
                "windows_service:{}".format(svc_name),
                process=proc,
                windows=svc_name,
            )
        if proc:
            add("process", "process:{}".format(proc), process=proc)
    for port_obj in service.get("service_ports") or []:
        spec = format_service_port_spec(port_obj)
        if spec:
            add("port", spec, process=process)
    return rows


def service_choices(services):
    """Autocomplete rows for service names, ports, and processes."""
    rows = []
    for service in _active_services(services):
        svc_name = (service.get("name") or "").strip()
        for kind, spec, process, windows in _service_spec_rows(service):
            if kind == "process":
                shown = "process {}".format(process or spec.split(":", 1)[-1])
            elif kind == "windows_service":
                shown = "windows service {}".format(windows or spec.split(":", 1)[-1])
            else:
                shown = spec
            rows.append(
                {
                    "kind": kind,
                    "service": svc_name,
                    "spec": spec,
                    "process": process,
                    "windows": windows,
                    "name": svc_name,
                    "insert": spec,
                    "label": "{}    ({})".format(svc_name, shown),
                }
            )
    rows.sort(key=lambda row: (row["service"], row["kind"], row["spec"]))
    return rows


def filter_service_choices(rows, typed, limit=40):
    """Case-sensitive matches on the service name, spec, or process name."""
    text = (typed or "").strip()
    if not text:
        return []
    matched = []
    for row in rows:
        fields = (
            row.get("service") or "",
            row.get("spec") or "",
            row.get("process") or "",
            row.get("windows") or "",
        )
        if any(text in field for field in fields):
            matched.append(row)

    def rank(row):
        fields = (
            row.get("service") or "",
            row.get("spec") or "",
            row.get("process") or "",
            row.get("windows") or "",
        )
        exact = text in fields
        starts = any(field.startswith(text) for field in fields)
        process_hit = text in (row.get("process") or "") or text in (row.get("windows") or "")
        return (
            0 if exact else 1,
            0 if process_hit and row.get("kind") in ("process", "windows_service") else 1,
            0 if starts else 1,
            row.get("service") or "",
            row.get("spec") or "",
        )

    matched.sort(key=rank)
    return matched[:limit]


def _service_match_list(name, services, kind):
    parts = []
    for service in services:
        label = (service.get("name") or "").strip()
        if kind == "process":
            parts.append("process {} on service {}".format(name, label))
        elif kind == "windows":
            parts.append("windows service {} on service {}".format(name, label))
        else:
            parts.append("service {}".format(label))
    return "'{}' matches {}. Use a port, process:NAME, or windows_service:NAME.".format(
        name, ", ".join(parts)
    )


def specs_for_service_name(name, services):
    """Resolve a service name or process name to CLI service specs.

    A service name expands to every port and process on that service.
    A process name expands to ``process:NAME``. Matching is case sensitive.
    """
    text = (name or "").strip()
    if not text:
        raise SystemExit("Service name is empty.")
    active = _active_services(services)
    by_name = [item for item in active if (item.get("name") or "").strip() == text]
    by_process = [
        item
        for item in active
        if item not in by_name and (item.get("process_name") or "").strip() == text
    ]
    by_windows = []
    for item in active:
        if item in by_name or item in by_process:
            continue
        for win in item.get("windows_services") or []:
            if not isinstance(win, dict):
                continue
            if (win.get("service_name") or "").strip() == text or (
                win.get("process_name") or ""
            ).strip() == text:
                by_windows.append(item)
                break
        if (item.get("windows_service_name") or "").strip() == text and item not in by_windows:
            by_windows.append(item)
    kinds = [items for items in (by_name, by_process, by_windows) if items]
    if len(kinds) > 1:
        parts = []
        if by_name:
            parts.append(_service_match_list(text, by_name, "service"))
        if by_process:
            parts.append(_service_match_list(text, by_process, "process"))
        if by_windows:
            parts.append(_service_match_list(text, by_windows, "windows"))
        raise SystemExit(" ".join(parts))
    if len(by_name) > 1:
        raise SystemExit(_service_match_list(text, by_name, "service"))
    if len(by_process) > 1:
        raise SystemExit(_service_match_list(text, by_process, "process"))
    if len(by_windows) > 1:
        raise SystemExit(_service_match_list(text, by_windows, "windows"))
    if by_name:
        specs = [spec for _kind, spec, _process, _windows in _service_spec_rows(by_name[0])]
        if not specs:
            raise SystemExit("Service '{}' has no ports or process.".format(text))
        log("Matched service '{}' to {}".format(text, ", ".join(specs)))
        return specs
    if by_process:
        process = (by_process[0].get("process_name") or "").strip()
        spec = "process:{}".format(process)
        log(
            "Matched process '{}' on service {}".format(
                process, (by_process[0].get("name") or "").strip()
            )
        )
        return [spec]
    if by_windows:
        spec = _windows_spec_for_name(by_windows[0], text)
        log(
            "Matched windows service '{}' on service {}".format(
                text, (by_windows[0].get("name") or "").strip()
            )
        )
        return [spec]
    raise SystemExit("No service or process named '{}'.".format(text))


def _windows_spec_for_name(service, name):
    if (service.get("windows_service_name") or "").strip() == name:
        return "windows_service:{}".format(name)
    for win in service.get("windows_services") or []:
        if not isinstance(win, dict):
            continue
        if (win.get("service_name") or "").strip() == name:
            return "windows_service:{}".format(name)
        if (win.get("process_name") or "").strip() == name:
            return "process:{}".format(name)
    raise SystemExit("No windows service named '{}'.".format(name))


def service_tokens_need_catalog(tokens):
    for token in tokens or []:
        text = str(token).strip()
        if text and not service_token_is_spec(text):
            return True
    return False


def expand_service_tokens(tokens, services):
    """Leave port and process specs unchanged. Resolve bare names."""
    expanded = []
    for token in tokens or []:
        text = str(token).strip()
        if not text:
            continue
        if service_token_is_spec(text):
            parse_service_spec(text)
            expanded.append(text)
            continue
        expanded.extend(specs_for_service_name(text, services))
    return expanded


def side_label_filters(args):
    """Return include/exclude ``(key, value)`` lists for source and destination.

    Both-sides flags (``--app`` / ``--env`` / ``--loc`` / ``--label``) are
    prepended onto each side's include list. ``--src-*`` / ``--dst-*`` add
    to one side's include; ``--src-exclude-*`` / ``--dst-exclude-*`` go on
    that side's Explorer ``exclude`` list (Source/Destination is not).
    """
    both = parse_label_filters(args.app, args.env, args.loc, args.label)
    source_include = both + parse_label_filters(
        args.src_app, args.src_env, args.src_loc, args.src_label
    )
    destination_include = both + parse_label_filters(
        args.dst_app, args.dst_env, args.dst_loc, args.dst_label
    )
    source_exclude = parse_label_filters(
        args.src_exclude_app,
        args.src_exclude_env,
        args.src_exclude_loc,
        args.src_exclude_label,
    )
    destination_exclude = parse_label_filters(
        args.dst_exclude_app,
        args.dst_exclude_env,
        args.dst_exclude_loc,
        args.dst_exclude_label,
    )
    return source_include, destination_include, source_exclude, destination_exclude


def text(value):
    if value is None:
        return ""
    return str(value)


def bool_cell(value):
    if value is True:
        return "true"
    if value is False:
        return "false"
    return ""


def title_words(value, mapping):
    raw = text(value).strip()
    if not raw:
        return ""
    return mapping.get(raw.lower(), raw.replace("_", " ").title())


def protocol_name(proto):
    if proto is None or proto == "":
        return ""
    try:
        number = int(proto)
    except (TypeError, ValueError):
        return text(proto)
    return IANA_PROTOCOLS.get(number, str(number))


_BYTE_SCALES = {
    "b": 1,
    "kb": 1024,
    "mb": 1024 ** 2,
    "gb": 1024 ** 3,
    "tb": 1024 ** 4,
    "pb": 1024 ** 5,
}


def _byte_amount(value):
    """Bytes from a number, or from a KB / MB / GB / TB / PB amount.

    A bare number is already bytes. ``1024`` is the size of each unit,
    matching the scale this report used when it wrote those units.
    """
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    raw = str(value).strip()
    if not raw:
        return None
    parts = raw.split()
    if len(parts) == 1:
        token = parts[0]
        unit = ""
        for suffix in ("pb", "tb", "gb", "mb", "kb", "b"):
            if token.lower().endswith(suffix) and len(token) > len(suffix):
                unit = suffix
                token = token[: -len(suffix)]
                break
        number_text = token
        unit_name = unit or "b"
    elif len(parts) == 2:
        number_text, unit_name = parts[0], parts[1].lower()
    else:
        return None
    if unit_name not in _BYTE_SCALES:
        return None
    try:
        number = float(number_text)
    except ValueError:
        return None
    return number * _BYTE_SCALES[unit_name]


def format_ui_bytes(value):
    """Whole bytes, so Bytes In and Bytes Out can be summed."""
    amount = _byte_amount(value)
    if amount is None:
        return ""
    return str(int(round(amount)))


def format_ui_megabytes(value):
    """Megabytes from a byte count. One MB is 1024 * 1024 bytes."""
    amount = _byte_amount(value)
    if amount is None:
        return ""
    shown = "{:.6f}".format(amount / _BYTE_SCALES["mb"])
    shown = shown.rstrip("0").rstrip(".")
    return shown or "0"


def first_dict(*candidates):
    for item in candidates:
        if isinstance(item, dict) and item:
            return item
    return {}


def endpoint_labels(side):
    obj = first_dict(
        (side or {}).get("workload"),
        (side or {}).get("virtual_service"),
        (side or {}).get("virtual_server"),
        (side or {}).get("cloud_resource"),
    )
    out = {}
    for lab in obj.get("labels") or []:
        if not isinstance(lab, dict):
            continue
        key = lab.get("key")
        if key:
            out[key] = text(lab.get("value"))
    return out


def endpoint_workload(side):
    return first_dict((side or {}).get("workload"))


def endpoint_name(side):
    wl = endpoint_workload(side)
    if wl.get("name"):
        return text(wl.get("name"))
    vs = first_dict(
        (side or {}).get("virtual_service"),
        (side or {}).get("virtual_server"),
    )
    return text(vs.get("name"))


def endpoint_hostname(side):
    return text(endpoint_workload(side).get("hostname"))


def endpoint_managed(side):
    wl = endpoint_workload(side)
    if not wl:
        return ""
    if "managed" in wl:
        return bool_cell(wl.get("managed"))
    return ""


def endpoint_enforcement(side):
    wl = endpoint_workload(side)
    if wl.get("enforcement_mode"):
        raw = wl.get("enforcement_mode")
    else:
        vserver = first_dict((side or {}).get("virtual_server"))
        if vserver.get("enforcement_mode"):
            raw = vserver.get("enforcement_mode")
        else:
            vs = first_dict((side or {}).get("virtual_service"))
            raw = vs.get("workload_enforcement_mode")
    return title_words(raw, {})


def format_ui_timestamp(value):
    """Explorer export clock: local ``DD/MM/YYYY  HH:MM:SS``."""
    raw = text(value).strip()
    if not raw:
        return ""
    try:
        stamp = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        parsed = datetime.fromisoformat(stamp)
    except ValueError:
        return raw
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone().strftime("%d/%m/%Y  %H:%M:%S")


def connection_state_cell(value):
    """Explorer leaves the flow state in lower case (``timed out``, ``active``)."""
    return text(value).strip().replace("_", " ").lower()


def _cloud_value(side, keys):
    side = side or {}
    containers = (
        side,
        first_dict(side.get("cloud_resource")),
        first_dict(side.get("cloud")),
        endpoint_workload(side),
    )
    for container in containers:
        for key in keys:
            value = container.get(key)
            if value not in (None, ""):
                return text(value)
    return ""


# Cloud columns Explorer always includes. Values are taken from the flow
# when the PCE sends them.
_CLOUD_FIELDS = (
    ("CSP ID", ("csp_id",)),
    ("Account ID", ("account_id",)),
    ("Tenant ID", ("tenant_id",)),
    ("Detail Type", ("detail_type",)),
    ("Object Type", ("object_type",)),
    ("Category", ("category",)),
    ("Sub Category", ("sub_category", "subcategory")),
    ("Region", ("region",)),
)


def _is_any_iplist_name(name):
    """True for the PCE catch-all list, e.g. ``Any`` or ``Any (0.0.0.0/0 and ::/0)``."""
    lowered = (name or "").strip().lower()
    if not lowered:
        return False
    if lowered == "any":
        return True
    return lowered.startswith("any (") or lowered.startswith("any(")


def endpoint_iplists(side):
    lists = (side or {}).get("ip_lists") or []
    names = []
    for item in lists:
        if isinstance(item, dict) and item.get("name"):
            name = text(item.get("name"))
        elif isinstance(item, str):
            name = item
        else:
            continue
        if _is_any_iplist_name(name):
            continue
        names.append(name)
    return "; ".join(names)


def _compile_ip_spec(from_ip, to_ip):
    """Turn one PCE ``ip_ranges`` row into a comparable spec, or None."""
    from_ip = (from_ip or "").strip()
    to_ip = (to_ip or "").strip()
    if not from_ip:
        return None
    try:
        if "/" in from_ip:
            return ("net", ipaddress.ip_network(from_ip, strict=False))
        start = ipaddress.ip_address(from_ip)
        end = ipaddress.ip_address(to_ip) if to_ip else start
        if start.version != end.version:
            return None
        if end < start:
            start, end = end, start
        return ("range", start, end)
    except ValueError:
        return None


def _addr_in_specs(addr, specs):
    for spec in specs:
        kind = spec[0]
        if kind == "net":
            try:
                if addr in spec[1]:
                    return True
            except TypeError:
                continue
        else:
            start, end = spec[1], spec[2]
            if addr.version == start.version and start <= addr <= end:
                return True
    return False


def compile_ip_lists(ip_lists):
    """Build ``[(name, includes, excludes), ...]`` from PCE IP list objects."""
    compiled = []
    for item in ip_lists or []:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        if not name or _is_any_iplist_name(name):
            continue
        includes = []
        excludes = []
        for rng in item.get("ip_ranges") or []:
            if not isinstance(rng, dict):
                continue
            spec = _compile_ip_spec(rng.get("from_ip"), rng.get("to_ip"))
            if spec is None:
                continue
            if rng.get("exclusion"):
                excludes.append(spec)
            else:
                includes.append(spec)
        if includes and all(
            spec[0] == "net" and spec[1].prefixlen == 0 for spec in includes
        ):
            continue
        if includes:
            compiled.append((name, includes, excludes))
    return compiled


class IPListIndex:
    """Match an IP against every PCE IP list (single IPs and ranges)."""

    def __init__(self, ip_lists):
        self._compiled = compile_ip_lists(ip_lists)
        self._cache = {}

    def match(self, ip):
        raw = text(ip)
        if not raw:
            return ""
        if raw in self._cache:
            return self._cache[raw]
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            self._cache[raw] = ""
            return ""
        names = []
        for name, includes, excludes in self._compiled:
            if not _addr_in_specs(addr, includes):
                continue
            if excludes and _addr_in_specs(addr, excludes):
                continue
            names.append(name)
        names.sort(key=lambda item: item.lower())
        joined = ";".join(names)
        self._cache[raw] = joined
        return joined


def fetch_ip_list_index(config, session_login_username, login_session_token, sync_timeout=None):
    """Download PCE IP lists and return an :class:`IPListIndex` (empty on error)."""
    path = track_temp_file(
        run_unique_path(
            JSON_DIR, config.get("ip_lists_filename") or "ip_lists.json"
        )
    )
    try:
        ip_lists = getAllIPListsAPI(
            session_login_username,
            login_session_token,
            config["pce_fqdn"],
            config["pce_port"],
            config["api_version"],
            config["org_id"],
            config.get("api_ip_lists_url") or "sec_policy/active/ip_lists",
            config["ssl_verify"],
            path,
            timeout=sync_timeout,
        )
    except Exception as exc:
        log("Could not fetch IP lists ({}); Source/Destination IPlists will be empty.".format(exc))
        return IPListIndex([])
    index = IPListIndex(ip_lists)
    log("Compiled {} IP lists for IP matching".format(len(index._compiled)))
    return index


def destination_fqdn(side):
    return text((side or {}).get("fqdn") or (side or {}).get("fqdn_name"))


def transmission_cell(flow, dst_ip):
    raw = flow.get("transmission")
    if raw:
        return text(raw).replace("_", " ").title()
    if not dst_ip:
        return "Unicast"
    try:
        addr = ipaddress.ip_address(dst_ip)
    except ValueError:
        return "Unicast"
    if addr.is_multicast:
        return "Multicast"
    if str(addr) in ("255.255.255.255", "ff02::1"):
        return "Broadcast"
    return "Unicast"


def reported_by(flow):
    direction = text(flow.get("flow_direction")).lower()
    if direction in ("inbound", "in"):
        return "Destination"
    return "Source"


def enforcement_boundary_cell(flow):
    names = []
    for item in flow.get("enforcement_boundaries") or []:
        if isinstance(item, dict) and item.get("name"):
            names.append(text(item.get("name")))
    if names:
        return "; ".join(names)
    return title_words(flow.get("boundary_decision"), {})


def display_name_for_key(key, dimension_map):
    """Display name from label dimensions. Otherwise the key itself."""
    if key in dimension_map and dimension_map[key]:
        return dimension_map[key]
    return (key or "").replace("_", " ")


def collect_label_keys(flows):
    keys = set()
    for flow in flows:
        if not isinstance(flow, dict):
            continue
        keys.update(endpoint_labels(flow.get("src")).keys())
        keys.update(endpoint_labels(flow.get("dst")).keys())
    return keys


def label_keys_from_collection(labels):
    keys = set()
    for lab in labels or []:
        if isinstance(lab, dict) and lab.get("key"):
            keys.add(lab["key"])
    return keys


def label_columns(flows, dimension_map, extra_keys=None):
    """Return ``[(display_name, [key, ...]), ...]`` in PCE dimension order.

    The column set is whatever ``label_dimensions`` returned, then any
    other key from the labels catalog or from the flows. Nothing is added
    from a fixed list of label types. Keys that share a display name,
    such as ``OS`` and ``os``, become one column.
    """
    dimension_map = dict(dimension_map or {})
    ordered = []
    seen = set()

    def add(key):
        key = (key or "").strip()
        if not key or key in seen:
            return
        seen.add(key)
        ordered.append(key)

    for key in dimension_map:
        add(key)
    for key in extra_keys or ():
        add(key)
    for key in sorted(collect_label_keys(flows)):
        add(key)

    grouped = {}
    columns = []
    for key in ordered:
        display = display_name_for_key(key, dimension_map)
        if not display:
            continue
        if display in grouped:
            grouped[display].append(key)
            continue
        grouped[display] = [key]
        columns.append((display, grouped[display]))
    return columns


# Fixed Explorer CSV columns. Label columns are not listed here; they are
# inserted from label dimensions between Enforcement and FQDN.
_SOURCE_BEFORE_LABELS = (
    "Source IP",
    "Source IPList",
    "Source Name",
    "Source Hostname",
    "Source Enforcement",
)
_SOURCE_AFTER_LABELS = (
    "Source FQDN",
    "Source CSP ID",
    "Source Account ID",
    "Source Tenant ID",
    "Source Detail Type",
    "Source Object Type",
    "Source Category",
    "Source Sub Category",
    "Source Region",
    "Consuming Process",
    "Consuming Service",
    "Consuming Username",
)
_DEST_BEFORE_LABELS = (
    "Destination IP",
    "Destination IPList",
    "Destination Name",
    "Destination Hostname",
    "Destination Enforcement",
)
_DEST_AFTER_LABELS = (
    "Destination FQDN",
    "Transmission",
    "Destination CSP ID",
    "Destination Account ID",
    "Destination Tenant ID",
    "Destination Detail Type",
    "Destination Object Type",
    "Destination Category",
    "Destination Sub Category",
    "Destination Region",
    "Port",
    "Protocol",
    "Process",
    "Service",
    "Username",
    "Num Flows",
    "Bytes In",
    "Bytes Out",
    "Connection State",
    "Reported Policy Decision",
    "Reported by",
    "First Detected",
    "Last Detected",
    "Bytes in (MB)",
    "Bytes out (MB)",
)
LEADING_UI_COLUMNS = _SOURCE_BEFORE_LABELS + _DEST_BEFORE_LABELS


def ui_headers(label_cols):
    """Explorer CSV header. Label columns use each type's display name."""
    source_labels = ["Source {}".format(display) for display, _keys in (label_cols or ())]
    dest_labels = [
        "Destination {}".format(display) for display, _keys in (label_cols or ())
    ]
    return (
        list(_SOURCE_BEFORE_LABELS)
        + source_labels
        + list(_SOURCE_AFTER_LABELS)
        + list(_DEST_BEFORE_LABELS)
        + dest_labels
        + list(_DEST_AFTER_LABELS)
    )


def _label_cell(labels, keys):
    values = []
    for key in keys:
        value = labels.get(key, "")
        if value and value not in values:
            values.append(value)
    return "; ".join(values)


def flow_to_ui_row(flow, label_cols, _iplist_index=None):
    """One Explorer CSV row. IP lists are the ones on the flow."""
    src = flow.get("src") if isinstance(flow.get("src"), dict) else {}
    dst = flow.get("dst") if isinstance(flow.get("dst"), dict) else {}
    service = flow.get("service") if isinstance(flow.get("service"), dict) else {}
    timestamps = (
        flow.get("timestamp_range")
        if isinstance(flow.get("timestamp_range"), dict)
        else {}
    )
    src_labels = endpoint_labels(src)
    dst_labels = endpoint_labels(dst)
    process = text(service.get("process_name"))
    windows_service = text(service.get("windows_service_name"))
    username = text(service.get("user_name"))
    reporter = reported_by(flow)
    consuming_process = consuming_service = consuming_user = ""
    provider_process = provider_service = provider_user = ""
    if reporter == "Destination":
        provider_process, provider_service, provider_user = (
            process,
            windows_service,
            username,
        )
    else:
        consuming_process, consuming_service, consuming_user = (
            process,
            windows_service,
            username,
        )

    row = {
        "Source IP": text(src.get("ip")),
        "Source IPList": endpoint_iplists(src),
        "Source Name": endpoint_name(src),
        "Source Hostname": endpoint_hostname(src),
        "Source Enforcement": endpoint_enforcement(src),
        "Source FQDN": destination_fqdn(src),
        "Consuming Process": consuming_process,
        "Consuming Service": consuming_service,
        "Consuming Username": consuming_user,
        "Destination IP": text(dst.get("ip")),
        "Destination IPList": endpoint_iplists(dst),
        "Destination Name": endpoint_name(dst),
        "Destination Hostname": endpoint_hostname(dst),
        "Destination Enforcement": endpoint_enforcement(dst),
        "Destination FQDN": destination_fqdn(dst),
        "Transmission": transmission_cell(flow, dst.get("ip")),
        "Port": text(service.get("port")),
        "Protocol": protocol_name(service.get("proto")),
        "Process": provider_process,
        "Service": provider_service,
        "Username": provider_user,
        "Num Flows": text(flow.get("num_connections")),
        "Bytes In": format_ui_bytes(flow.get("dst_bi")),
        "Bytes Out": format_ui_bytes(flow.get("dst_bo")),
        "Connection State": connection_state_cell(flow.get("state")),
        "Reported Policy Decision": title_words(
            flow.get("policy_decision"), POLICY_DECISION_UI
        ),
        "Reported by": reporter,
        "First Detected": format_ui_timestamp(timestamps.get("first_detected")),
        "Last Detected": format_ui_timestamp(timestamps.get("last_detected")),
        "Bytes in (MB)": format_ui_megabytes(flow.get("dst_bi")),
        "Bytes out (MB)": format_ui_megabytes(flow.get("dst_bo")),
    }
    for header, keys in _CLOUD_FIELDS:
        row["Source {}".format(header)] = _cloud_value(src, keys)
        row["Destination {}".format(header)] = _cloud_value(dst, keys)
    for display, keys in label_cols or ():
        row["Source {}".format(display)] = _label_cell(src_labels, keys)
        row["Destination {}".format(display)] = _label_cell(dst_labels, keys)
    return row


def write_ui_csv(flows, path, dimension_map, extra_label_keys=None, iplist_index=None):
    """Write Explorer-UI-shaped CSV (same columns as a Traffic table export)."""
    label_cols = label_columns(flows, dimension_map, extra_label_keys)
    headers = ui_headers(label_cols)
    with open(path, "w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=headers, extrasaction="ignore")
        writer.writeheader()
        for flow in flows:
            if not isinstance(flow, dict):
                continue
            writer.writerow(flow_to_ui_row(flow, label_cols, iplist_index))


def fetch_label_dimension_map(config, session_login_username, login_session_token, sync_timeout=None):
    """Best-effort GET of org label dimensions for UI display names.

    ``/label_dimensions`` is experimental. A 404/401 leaves display names
    to the label keys found on the flows and in the labels catalog.
    """
    headers = {
        "Accept": "application/json",
        "Authorization": "{}:{}".format(session_login_username, login_session_token),
    }
    url = "{}:{}/{}/{}/label_dimensions".format(
        config["pce_fqdn"],
        config["pce_port"],
        config["api_version"],
        config["org_id"],
    )
    try:
        data = getAPI(
            url,
            headers,
            session_login_username,
            login_session_token,
            config["ssl_verify"],
            timeout=sync_timeout,
        )
    except Exception as exc:
        log("Could not fetch label_dimensions ({}).".format(exc))
        return {}
    mapping = {}
    if not isinstance(data, list):
        return mapping
    for dim in data:
        if not isinstance(dim, dict):
            continue
        key = dim.get("key")
        display = dim.get("display_name")
        if not display:
            info = dim.get("display_info")
            if isinstance(info, dict):
                display = info.get("display_name")
        if key and display:
            mapping[key] = display
    if mapping:
        log(
            "Label dimensions: {}".format(
                ", ".join("{}={}".format(k, mapping[k]) for k in sorted(mapping))
            )
        )
    return mapping


def is_label_group_value(value):
    return str(value or "").startswith(LABEL_GROUP_PREFIX)


def is_ip_list_value(value):
    return str(value or "").startswith(IP_LIST_PREFIX)


def is_workload_value(value):
    return str(value or "").startswith(WORKLOAD_PREFIX)


def label_group_name(value):
    return str(value or "")[len(LABEL_GROUP_PREFIX) :].strip()


def ip_list_name(value):
    return str(value or "")[len(IP_LIST_PREFIX) :].strip()


def _label_ref(href, key, value):
    ref = {"href": href}
    if key:
        ref["key"] = key
    if value:
        ref["value"] = value
    return {"label": ref}


def _ip_list_ref(href):
    return {"ip_list": {"href": href}}


def _workload_ref(href):
    return {"workload": {"href": href}}


def _ref_href(ref):
    for key in ("label", "ip_list", "label_group", "workload"):
        item = ref.get(key) if isinstance(ref, dict) else None
        if isinstance(item, dict) and item.get("href"):
            return item["href"]
    return ""


def expand_label_group_members(group, groups_by_href, seen_groups=None, seen_labels=None):
    """Return label refs for one group, including nested groups of the same key."""
    if seen_groups is None:
        seen_groups = set()
    if seen_labels is None:
        seen_labels = set()
    href = group.get("href")
    if href:
        if href in seen_groups:
            return []
        seen_groups.add(href)
    key = (group.get("key") or "").strip()
    members = []
    for label in group.get("labels") or []:
        if not isinstance(label, dict):
            continue
        label_key = (label.get("key") or key).strip()
        if key and label_key and label_key != key:
            continue
        label_href = label.get("href")
        if not label_href or label_href in seen_labels:
            continue
        seen_labels.add(label_href)
        members.append(
            _label_ref(label_href, label_key or key, (label.get("value") or "").strip())
        )
    for sub in group.get("sub_groups") or []:
        if not isinstance(sub, dict):
            continue
        nested = groups_by_href.get(sub.get("href"))
        if not isinstance(nested, dict):
            continue
        nested_key = (nested.get("key") or key).strip()
        if key and nested_key and nested_key != key:
            continue
        members.extend(
            expand_label_group_members(nested, groups_by_href, seen_groups, seen_labels)
        )
    return members


def find_label_group(groups, key, name):
    """Match a group on its key and exact name."""
    wanted_key = (key or "").strip()
    wanted_name = (name or "").strip()
    exact = None
    for group in groups or []:
        if not isinstance(group, dict) or group.get("deleted_at"):
            continue
        if (group.get("key") or "").strip() != wanted_key:
            continue
        current = (group.get("name") or "").strip()
        if current == wanted_name and exact is None:
            exact = group
    return exact


def _active_labels(labels):
    found = []
    seen = set()
    for item in labels or []:
        if not isinstance(item, dict):
            continue
        if item.get("deleted") or item.get("deleted_at"):
            continue
        key = (item.get("key") or "").strip()
        value = item.get("value")
        if value is None or not key:
            continue
        pair = (key, str(value).strip())
        if not pair[1] or pair in seen:
            continue
        seen.add(pair)
        found.append(item)
    return found


def _active_groups(groups):
    found = []
    seen = set()
    for item in groups or []:
        if not isinstance(item, dict) or item.get("deleted_at"):
            continue
        key = (item.get("key") or "").strip()
        name = (item.get("name") or "").strip()
        if not key or not name:
            continue
        pair = (key, name)
        if pair in seen:
            continue
        seen.add(pair)
        found.append(item)
    return found


def _active_ip_lists(ip_lists):
    found = []
    for item in ip_lists or []:
        if not isinstance(item, dict) or item.get("deleted") or item.get("deleted_at"):
            continue
        name = (item.get("name") or "").strip()
        if not name or not item.get("href") or _is_any_iplist_name(name):
            continue
        found.append(item)
    return found


def workload_is_managed(item):
    managed = item.get("managed") if isinstance(item, dict) else None
    if isinstance(managed, bool):
        return managed
    if isinstance(managed, str):
        return managed.strip().lower() == "true"
    agent = item.get("agent") if isinstance(item, dict) else None
    ven = item.get("ven") if isinstance(item, dict) else None
    for ref in (agent, ven):
        if isinstance(ref, dict) and ref.get("href"):
            return True
    return False


def workload_hostname(item):
    return (item.get("hostname") or "").strip() if isinstance(item, dict) else ""


def workload_name(item):
    return (item.get("name") or "").strip() if isinstance(item, dict) else ""


def workload_match_text(item):
    return workload_hostname(item) or workload_name(item)


def _active_workloads(workloads):
    found = []
    seen = set()
    for item in workloads or []:
        if not isinstance(item, dict) or item.get("deleted") or item.get("deleted_at"):
            continue
        href = item.get("href")
        if not href or href in seen:
            continue
        if not workload_match_text(item):
            continue
        seen.add(href)
        found.append(item)
    return found


def _workload_name_hit(item, text):
    host = workload_hostname(item)
    other = workload_name(item)
    return text == host or text == other


def _workload_choice_insert(row, same_name):
    workloads = [item for item in same_name if item["kind"] == "workload"]
    others_same_state = [
        item
        for item in workloads
        if item["key"] == row["key"] and item.get("href") != row.get("href")
    ]
    if len(workloads) == 1:
        return WORKLOAD_PREFIX + row["name"]
    if not others_same_state:
        return "workload:{}:{}".format(row["key"], row["name"])
    return "workload:href:" + row["href"]


def _match_list(name, labels, groups, ip_lists=None, workloads=None):
    parts = []
    for item in labels:
        parts.append("label {}={}".format((item.get("key") or "").strip(), str(item.get("value")).strip()))
    for item in groups:
        parts.append(
            "label group {}={}".format((item.get("key") or "").strip(), (item.get("name") or "").strip())
        )
    for item in ip_lists or []:
        parts.append("IP list {}".format((item.get("name") or "").strip()))
    for item in workloads or []:
        state = "managed" if workload_is_managed(item) else "unmanaged"
        parts.append("workload {} ({})".format(workload_match_text(item), state))
    return "'{}' matches {}. Use KEY=VALUE, iplist:NAME, or workload:managed:NAME.".format(
        name, ", ".join(parts)
    )


def match_name(name, labels, groups, ip_lists=None, workloads=None):
    """Return ``(key, value)`` for a label, label group, IP list, or workload.

    ``KEY=VALUE`` is accepted as written. ``iplist:NAME`` selects that IP
    list. ``workload:managed:NAME`` or ``workload:unmanaged:NAME`` selects
    that hostname. A bare name must match one label, label group, IP list,
    or workload hostname exactly, including case.
    """
    text = (name or "").strip()
    if not text:
        raise SystemExit("Label name is empty.")
    if is_workload_value(text):
        if text in ("workload:", "workload:managed:", "workload:unmanaged:", "workload:href:"):
            raise SystemExit("Workload hostname is empty.")
        return WORKLOAD_FILTER_KEY, text
    if is_ip_list_value(text):
        list_name = ip_list_name(text)
        if not list_name:
            raise SystemExit("IP list name is empty.")
        return IP_LIST_FILTER_KEY, IP_LIST_PREFIX + list_name
    if "=" in text:
        key, value = text.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key or not value:
            raise SystemExit(
                "Invalid label {!r}. Expected a name or KEY=VALUE.".format(text)
            )
        return key, value
    labels = _active_labels(labels)
    groups = _active_groups(groups)
    ip_lists = _active_ip_lists(ip_lists)
    workloads = _active_workloads(workloads)
    exact_labels = [item for item in labels if str(item.get("value")).strip() == text]
    exact_groups = [item for item in groups if (item.get("name") or "").strip() == text]
    exact_lists = [item for item in ip_lists if (item.get("name") or "").strip() == text]
    exact_workloads = [item for item in workloads if _workload_name_hit(item, text)]
    return _choose_name_hit(text, exact_labels, exact_groups, exact_lists, exact_workloads)


def _choose_name_hit(name, labels, groups, ip_lists=None, workloads=None):
    ip_lists = list(ip_lists or [])
    workloads = list(workloads or [])
    categories = [items for items in (labels, groups, ip_lists, workloads) if items]
    if len(categories) > 1:
        raise SystemExit(_match_list(name, labels, groups, ip_lists, workloads))
    if len(labels) > 1:
        keys = {(item.get("key") or "").strip() for item in labels}
        if len(keys) != 1:
            raise SystemExit(_match_list(name, labels, groups, ip_lists, workloads))
    if len(groups) > 1:
        keys = {(item.get("key") or "").strip() for item in groups}
        if len(keys) != 1:
            raise SystemExit(_match_list(name, [], groups, ip_lists, workloads))
    if len(ip_lists) > 1:
        raise SystemExit(_match_list(name, [], [], ip_lists, workloads))
    if len(workloads) > 1:
        raise SystemExit(_match_list(name, [], [], [], workloads))
    if labels:
        item = labels[0]
        key = (item.get("key") or "").strip()
        value = str(item.get("value")).strip()
        log("Matched '{}' to label {}={}".format(name, key, value))
        return key, value
    if groups:
        item = groups[0]
        key = (item.get("key") or "").strip()
        group_name = (item.get("name") or "").strip()
        log("Matched '{}' to label group {}={}".format(name, key, group_name))
        return key, LABEL_GROUP_PREFIX + group_name
    if ip_lists:
        list_name = (ip_lists[0].get("name") or "").strip()
        log("Matched '{}' to IP list {}".format(name, list_name))
        return IP_LIST_FILTER_KEY, IP_LIST_PREFIX + list_name
    if workloads:
        item = workloads[0]
        host = workload_match_text(item)
        state = "managed" if workload_is_managed(item) else "unmanaged"
        log("Matched '{}' to {} workload {}".format(name, state, host))
        return WORKLOAD_FILTER_KEY, "workload:href:" + item["href"]
    raise SystemExit(
        "No label, label group, IP list, or workload named '{}'.".format(name)
    )


def _name_tokens(args, attr):
    tokens = []
    for item in getattr(args, attr, None) or []:
        text = str(item).strip()
        if text:
            tokens.append(text)
    return tokens


NAME_FILTER_ATTRS = (
    "label_name",
    "src_label_name",
    "dst_label_name",
    "src_exclude_name",
    "dst_exclude_name",
)


def _is_ipv4_or_cidr(text):
    raw = (text or "").strip()
    if not raw or "=" in raw:
        return False
    lower = raw.lower()
    if lower.startswith(("iplist:", "workload:", "fqdn:", "ip:", "group:")):
        return False
    if ":" in raw:
        return False
    body, sep, mask = raw.partition("/")
    parts = body.split(".")
    if len(parts) != 4 or not all(part.isdigit() for part in parts):
        return False
    if sep and not mask.isdigit():
        return False
    return True


def normalize_ipv4_cidr(text):
    """IPv4 only. No mask becomes /32. A mask is kept and host bits are cleared."""
    raw = (text or "").strip()
    if raw.lower().startswith("ip:"):
        raw = raw[3:].strip()
    if not raw:
        raise SystemExit("IP address is empty.")
    if ":" in raw:
        raise SystemExit("IP address must be IPv4: {}".format(raw))
    try:
        if "/" not in raw:
            ipaddress.IPv4Address(raw)
            return "{}/32".format(raw)
        network = ipaddress.IPv4Network(raw, strict=False)
    except ValueError:
        raise SystemExit(
            "IP address must be IPv4, with an optional mask such as /24: {}".format(
                raw
            )
        )
    return str(network)


def explicit_cidr(text):
    """Return a normalized CIDR when the token is an address, else None.

    A slash or an ``ip:`` prefix is an address. A bare address is left for
    name matching so a label whose value is that address can still be chosen.
    """
    raw = (text or "").strip()
    if not raw:
        return None
    if raw.lower().startswith("ip:") or ("/" in raw and _is_ipv4_or_cidr(raw)):
        return normalize_ipv4_cidr(raw)
    return None


def ipv4_choice(text):
    """Autocomplete row for a typed IPv4 address or CIDR."""
    raw = (text or "").strip()
    if not raw or not (raw.lower().startswith("ip:") or _is_ipv4_or_cidr(raw)):
        return None
    try:
        cidr = normalize_ipv4_cidr(raw)
    except SystemExit:
        return None
    return {
        "kind": "ip_address",
        "name": cidr,
        "label": "{}    (IPv4)".format(cidr),
        "insert": cidr,
    }


def bare_names_present(args):
    """True when a name token still has to be matched against the PCE."""
    for attr in NAME_FILTER_ATTRS:
        for token in _name_tokens(args, attr):
            if explicit_cidr(token) is None:
                return True
    return False


def name_filters(args, labels, groups, ip_lists=None, workloads=None):
    """Resolve bare names into ``(key, value)`` lists for each side."""
    def resolve(token):
        cidr = explicit_cidr(token)
        if cidr:
            return IP_ADDRESS_FILTER_KEY, cidr
        try:
            return match_name(token, labels, groups, ip_lists, workloads)
        except SystemExit:
            if _is_ipv4_or_cidr(token):
                return IP_ADDRESS_FILTER_KEY, normalize_ipv4_cidr(token)
            raise

    both = [resolve(token) for token in _name_tokens(args, "label_name")]
    source = [resolve(token) for token in _name_tokens(args, "src_label_name")]
    destination = [resolve(token) for token in _name_tokens(args, "dst_label_name")]
    source_exclude = [resolve(token) for token in _name_tokens(args, "src_exclude_name")]
    destination_exclude = [
        resolve(token) for token in _name_tokens(args, "dst_exclude_name")
    ]
    return (
        both + source,
        both + destination,
        source_exclude,
        destination_exclude,
    )


def label_name_choices(labels, groups, ip_lists=None, workloads=None):
    """Autocomplete rows for labels, label groups, IP lists, and workloads.

    A name that exists once is inserted as that name. A repeated name is
    inserted as ``key=value``, ``key=group:name``, ``iplist:name``, or
    ``workload:managed:name``. Workload rows show managed or unmanaged.
    """
    rows = []
    for item in _active_labels(labels):
        rows.append(
            {
                "kind": "label",
                "key": (item.get("key") or "").strip(),
                "name": str(item.get("value")).strip(),
            }
        )
    for item in _active_groups(groups):
        rows.append(
            {
                "kind": "group",
                "key": (item.get("key") or "").strip(),
                "name": (item.get("name") or "").strip(),
            }
        )
    for item in _active_ip_lists(ip_lists):
        rows.append(
            {
                "kind": "ip_list",
                "key": "ip_list",
                "name": (item.get("name") or "").strip(),
            }
        )
    for item in _active_workloads(workloads):
        host = workload_hostname(item)
        other = workload_name(item)
        managed = workload_is_managed(item)
        rows.append(
            {
                "kind": "workload",
                "key": "managed" if managed else "unmanaged",
                "name": host or other,
                "alias": other if host and other and other != host else "",
                "href": item.get("href"),
                "managed": managed,
            }
        )
    counts = {}
    for row in rows:
        counts[row["name"]] = counts.get(row["name"], 0) + 1
    for row in rows:
        same_name = [item for item in rows if item["name"] == row["name"]]
        if counts[row["name"]] == 1:
            row["insert"] = row["name"]
        elif row["kind"] == "group":
            row["insert"] = "{}={}{}".format(row["key"], LABEL_GROUP_PREFIX, row["name"])
        elif row["kind"] == "ip_list":
            row["insert"] = IP_LIST_PREFIX + row["name"]
        elif row["kind"] == "workload":
            row["insert"] = _workload_choice_insert(row, same_name)
        else:
            row["insert"] = "{}={}".format(row["key"], row["name"])
        if row["kind"] == "group":
            row["label"] = "{}    (group, {})".format(row["name"], row["key"])
        elif row["kind"] == "ip_list":
            row["label"] = "{}    (ip list)".format(row["name"])
        elif row["kind"] == "workload":
            state = "managed" if row.get("managed") else "unmanaged"
            extra = ", {}".format(row["alias"]) if row.get("alias") else ""
            row["label"] = "{}    ({}{})".format(row["name"], state, extra)
        else:
            row["label"] = "{}    ({})".format(row["name"], row["key"])
    rows.sort(key=lambda row: (row["name"], row["kind"], row["key"]))
    return rows


def filter_label_choices(rows, typed, limit=40):
    """Case-sensitive matches for the text being typed.

    Names that start with the text come first. A later part of the name
    still matches.
    """
    text = (typed or "").strip()
    if not text:
        return []
    matched = [
        row
        for row in rows
        if text in (row.get("name") or "") or text in (row.get("alias") or "")
    ]
    matched.sort(
        key=lambda row: (
            0 if row["name"].startswith(text) else 1,
            0 if row["name"] == text else 1,
            len(row["name"]),
            row["name"],
            0 if row["kind"] == "label" else 1 if row["kind"] == "group" else 2,
            row["key"],
        )
    )
    return matched[:limit]


def load_label_name_catalog(timeouts=None):
    """Download labels, label groups, and IP lists for autocomplete."""
    import contextlib
    import io

    config = get_credentials_and_config()
    if not config:
        raise RuntimeError("PCE config is missing. Open the Config tab and save it.")
    with contextlib.redirect_stdout(io.StringIO()):
        session_login_username, login_session_token, base_api_url = (
            authenticate_and_get_tokens(config)
        )
        if not all([session_login_username, login_session_token, base_api_url]):
            raise RuntimeError("Authentication failed. Check the Config tab.")
        try:
            labels = fetch_labels(
                config, session_login_username, login_session_token, timeouts
            )
            groups = fetch_label_groups(
                config, session_login_username, login_session_token, timeouts
            )
            ip_lists = fetch_ip_lists(
                config, session_login_username, login_session_token, timeouts
            )
            services = fetch_services(
                config, session_login_username, login_session_token, timeouts
            )
            workloads = fetch_workloads(
                config, session_login_username, login_session_token, timeouts
            )
        finally:
            cleanup_tracked_temp_files(True)
    return {
        "names": label_name_choices(labels, groups, ip_lists, workloads),
        "services": service_choices(services),
    }


def fetch_label_groups(config, session_login_username, login_session_token, timeouts=None):
    """Load draft label groups. Sync GET first, then the async collection."""
    timeouts = timeouts or {}
    headers = {
        "Accept": "application/json",
        "Authorization": "{}:{}".format(session_login_username, login_session_token),
    }
    url = "{}:{}/{}/{}/{}".format(
        config["pce_fqdn"],
        config["pce_port"],
        config["api_version"],
        config["org_id"],
        config["api_label_groups_url"],
    )
    try:
        data = getAPI(
            url,
            headers,
            session_login_username,
            login_session_token,
            config["ssl_verify"],
            timeout=timeouts.get("sync_timeout"),
        )
        if isinstance(data, dict) and isinstance(data.get("data"), list):
            data = data["data"]
        if isinstance(data, str):
            data = parse_async_collection(data)
        if isinstance(data, list):
            return data
    except Exception as exc:
        log("Sync label groups failed ({}); trying async.".format(exc))
    path = track_temp_file(run_unique_path(JSON_DIR, config["label_groups_filename"]))
    raw = getAllLabelGroupsASyncAPI(
        session_login_username,
        login_session_token,
        config["pce_fqdn"],
        config["pce_port"],
        config["api_version"],
        config["org_id"],
        config["api_label_groups_url"],
        config["ssl_verify"],
        path,
    )
    return parse_async_collection(raw)


def _resolve_group_filter(key, value, groups):
    name = label_group_name(value)
    if not name:
        raise SystemExit("Label group name is empty for key '{}'.".format(key))
    group = find_label_group(groups, key, name)
    if not group:
        raise SystemExit(
            "Label group '{}' with key '{}' was not found.".format(name, key)
        )
    by_href = {}
    for item in groups or []:
        if isinstance(item, dict) and item.get("href"):
            by_href[item["href"]] = item
    members = expand_label_group_members(group, by_href)
    if not members:
        raise SystemExit(
            "Label group '{}' (key={}) has no labels.".format(name, key)
        )
    log(
        "Label group {}={} -> {} label(s) ({})".format(
            key,
            name,
            len(members),
            ", ".join(ref["label"].get("value") or ref["label"]["href"] for ref in members),
        )
    )
    return members


def fetch_labels(config, session_login_username, login_session_token, timeouts=None):
    """Download the org label collection."""
    timeouts = timeouts or {}
    labels_path = track_temp_file(
        run_unique_path(JSON_DIR, config["labels_filename"])
    )
    labels_json = getAllLabelsASyncAPI(
        session_login_username,
        login_session_token,
        config["pce_fqdn"],
        config["pce_port"],
        config["api_version"],
        config["org_id"],
        config["api_labels_url"],
        config["ssl_verify"],
        labels_path,
        async_timeout=timeouts.get("async_timeout"),
        sync_timeout=timeouts.get("sync_timeout"),
        download_timeout=timeouts.get("download_timeout"),
    )
    return parse_async_collection(labels_json)


def fetch_ip_lists(config, session_login_username, login_session_token, timeouts=None):
    """Download the org IP list collection."""
    timeouts = timeouts or {}
    path = track_temp_file(
        run_unique_path(JSON_DIR, config.get("ip_lists_filename") or "ip_lists.json")
    )
    return getAllIPListsAPI(
        session_login_username,
        login_session_token,
        config["pce_fqdn"],
        config["pce_port"],
        config["api_version"],
        config["org_id"],
        config.get("api_ip_lists_url") or "sec_policy/active/ip_lists",
        config["ssl_verify"],
        path,
        timeout=timeouts.get("sync_timeout"),
    )


def fetch_services(config, session_login_username, login_session_token, timeouts=None):
    """Download the active policy service collection."""
    timeouts = timeouts or {}
    path = track_temp_file(
        run_unique_path(JSON_DIR, config.get("services_filename") or "services.json")
    )
    return getAllIPListsAPI(
        session_login_username,
        login_session_token,
        config["pce_fqdn"],
        config["pce_port"],
        config["api_version"],
        config["org_id"],
        config.get("api_services_url") or "sec_policy/active/services",
        config["ssl_verify"],
        path,
        timeout=timeouts.get("sync_timeout"),
    )


def fetch_workloads(config, session_login_username, login_session_token, timeouts=None):
    """Download managed and unmanaged workloads that are not deleted."""
    timeouts = timeouts or {}
    path = track_temp_file(
        run_unique_path(JSON_DIR, config.get("workloads_filename") or "workloads.json")
    )
    raw = getAllWorkloadsASyncAPI(
        session_login_username,
        login_session_token,
        config["pce_fqdn"],
        config["pce_port"],
        config["api_version"],
        config["org_id"],
        config.get("api_workloads_url") or "workloads",
        config["ssl_verify"],
        path,
        async_timeout=timeouts.get("async_timeout"),
        sync_timeout=timeouts.get("sync_timeout"),
        download_timeout=timeouts.get("download_timeout"),
        query="deleted=false",
    )
    return parse_async_collection(raw)


def find_ip_list(ip_lists, name):
    """Return the IP list whose name matches exactly, including case."""
    wanted = ip_list_name(name) if is_ip_list_value(name) else (name or "").strip()
    if not wanted:
        raise SystemExit("IP list name is empty.")
    found = [
        item
        for item in _active_ip_lists(ip_lists)
        if (item.get("name") or "").strip() == wanted
    ]
    if len(found) == 1:
        return found[0]
    if not found:
        raise SystemExit("IP list '{}' was not found.".format(wanted))
    raise SystemExit("IP list '{}' matches more than one list.".format(wanted))


def find_workload(workloads, value):
    """Return the workload selected by a ``workload:`` token."""
    text = (value or "").strip()
    active = _active_workloads(workloads)
    if text.startswith("workload:href:"):
        href = text[len("workload:href:") :]
        found = [item for item in active if item.get("href") == href]
    elif text.startswith("workload:managed:"):
        host = text[len("workload:managed:") :].strip()
        found = [
            item
            for item in active
            if workload_is_managed(item) and _workload_name_hit(item, host)
        ]
    elif text.startswith("workload:unmanaged:"):
        host = text[len("workload:unmanaged:") :].strip()
        found = [
            item
            for item in active
            if not workload_is_managed(item) and _workload_name_hit(item, host)
        ]
    elif text.startswith(WORKLOAD_PREFIX):
        host = text[len(WORKLOAD_PREFIX) :].strip()
        found = [item for item in active if _workload_name_hit(item, host)]
    else:
        found = [item for item in active if _workload_name_hit(item, text)]
    if len(found) == 1:
        return found[0]
    if not found:
        raise SystemExit("Workload '{}' was not found.".format(text))
    raise SystemExit(_match_list(text, [], [], [], found))


def resolve_label_hrefs(
    config,
    session_login_username,
    login_session_token,
    filters,
    timeouts=None,
    labels=None,
    groups=None,
    ip_lists=None,
    workloads=None,
):
    ip_filters = [(key, value) for key, value in filters if is_ip_list_value(value)]
    workload_filters = [(key, value) for key, value in filters if is_workload_value(value)]
    plain = [
        (key, value)
        for key, value in filters
        if not is_label_group_value(value)
        and not is_ip_list_value(value)
        and not is_workload_value(value)
    ]
    grouped = [(key, value) for key, value in filters if is_label_group_value(value)]
    labels = list(labels or [])
    resolved = {}
    if plain:
        if not labels:
            labels = fetch_labels(
                config, session_login_username, login_session_token, timeouts
            )
        missing = []
        for key, value in plain:
            pair = (key, value)
            if pair in resolved:
                continue
            href = getLabelhref(labels, value, key)
            if not href:
                missing.append("{}={}".format(key, value))
            else:
                resolved[pair] = {
                    "group": False,
                    "refs": [_label_ref(href, key, value)],
                }
                log("Resolved label {}={} -> {}".format(key, value, href))
        if missing:
            raise SystemExit(
                "Label(s) not found: {}".format(", ".join(missing))
            )
    if grouped:
        if groups is None:
            groups = fetch_label_groups(
                config, session_login_username, login_session_token, timeouts
            )
        for key, value in grouped:
            pair = (key, value)
            if pair in resolved:
                continue
            resolved[pair] = {
                "group": True,
                "refs": _resolve_group_filter(key, value, groups),
            }
    if ip_filters:
        if ip_lists is None:
            ip_lists = fetch_ip_lists(
                config, session_login_username, login_session_token, timeouts
            )
        for key, value in ip_filters:
            pair = (key, value)
            if pair in resolved:
                continue
            found = find_ip_list(ip_lists, value)
            resolved[pair] = {
                "group": False,
                "refs": [_ip_list_ref(found["href"])],
            }
            log("Resolved IP list {} -> {}".format(ip_list_name(value), found["href"]))
    if workload_filters:
        if workloads is None:
            workloads = fetch_workloads(
                config, session_login_username, login_session_token, timeouts
            )
        for key, value in workload_filters:
            pair = (key, value)
            if pair in resolved:
                continue
            found = find_workload(workloads, value)
            resolved[pair] = {
                "group": False,
                "refs": [_workload_ref(found["href"])],
            }
            log(
                "Resolved workload {} ({}) -> {}".format(
                    workload_match_text(found),
                    "managed" if workload_is_managed(found) else "unmanaged",
                    found["href"],
                )
            )
    return resolved, labels


def _merge_or_sets(or_by_key):
    """One OR list per key. Same-key groups are united, not crossed."""
    sets = []
    for refs in or_by_key.values():
        unique = []
        seen = set()
        for ref in refs:
            href = _ref_href(ref) or id(ref)
            if href in seen:
                continue
            seen.add(href)
            unique.append(ref)
        if unique:
            sets.append(unique)
    return sets


def split_address_filters(filters):
    """Separate IPv4 CIDR refs from label, IP list, and workload filters."""
    names = []
    addresses = []
    seen = set()
    for key, value in filters or []:
        if key == IP_ADDRESS_FILTER_KEY:
            if value not in seen:
                seen.add(value)
                addresses.append({"ip_address": value})
            continue
        names.append((key, value))
    return names, addresses


def _append_or_refs(groups, refs):
    """Each ref is an OR alternative to the existing include groups."""
    base = []
    if groups and groups != [[]]:
        base.extend(groups)
    seen = set()
    for ref in refs or []:
        key = json.dumps(ref, sort_keys=True)
        if key in seen:
            continue
        seen.add(key)
        base.append([ref])
    return base


def include_with_addresses(filters, resolved):
    """Label keys stay AND of OR-sets. Each address is its own OR group."""
    names, addresses = split_address_filters(filters)
    groups = include_groups_for_filters(names, resolved) if names else []
    return _append_or_refs(groups, addresses)


def exclude_with_addresses(filters, resolved):
    """Flat exclude. A flow is dropped when any entry, including an address, matches."""
    names, addresses = split_address_filters(filters)
    refs = exclude_refs_for_filters(names, resolved) if names else []
    seen = {json.dumps(ref, sort_keys=True) for ref in refs}
    for ref in addresses:
        key = json.dumps(ref, sort_keys=True)
        if key in seen:
            continue
        seen.add(key)
        refs.append(ref)
    return refs


def include_groups_for_filters(filters, resolved):
    """Explorer include: OR within one key, AND across keys.

    Labels and label-group members on the same key are alternatives.
    Each key contributes one label to an AND group, and the keys are crossed.
    """
    or_by_key = {}
    for key, value in filters:
        item = resolved[(key, value)]
        or_by_key.setdefault(key, []).extend(item["refs"])
    groups = [[]]
    for alternatives in _merge_or_sets(or_by_key):
        crossed = []
        for existing in groups:
            for alt in alternatives:
                crossed.append(existing + [alt])
        groups = crossed
    if not groups or groups == [[]]:
        return [[]]
    return groups


def exclude_refs_for_filters(filters, resolved):
    """Exclude a label group as AND of "not member".

    Explorer exclude drops a flow that matches any entry, so listing every
    member is (not A) AND (not B) AND (not C). That is the reverse of the
    include OR.
    """
    refs = []
    seen = set()
    for key, value in filters:
        for ref in resolved[(key, value)]["refs"]:
            href = _ref_href(ref) or id(ref)
            if href in seen:
                continue
            seen.add(href)
            refs.append(ref)
    return refs


def label_refs_for_filters(filters, resolved):
    """Build Explorer label objects for a flat AND include list.

    Label-group values must go through :func:`include_groups_for_filters`.
    """
    refs = []
    for key, value in filters:
        item = resolved[(key, value)]
        if item.get("group"):
            raise SystemExit(
                "Label group {}={} must be expanded before building a flat list.".format(
                    key, value
                )
            )
        refs.extend(item["refs"])
    return refs


def include_block(refs):
    """Explorer include is a nested OR-of-AND groups: ``[[label, label]]``.

    A list of lists is already that shape (label-group OR expansion).
    """
    if not refs:
        return [[]]
    if isinstance(refs[0], list):
        return refs
    return [list(refs)]


def exclude_block(refs):
    """Explorer exclude is a flat list of labels (Source/Destination is not)."""
    return list(refs or [])


def choose_query_op(args, src_include, dst_include):
    if args.query_op:
        return args.query_op
    if not src_include and not dst_include:
        return "and"
    if src_include == dst_include:
        return "or"
    return "and"


def build_payload(args, src_include, dst_include, src_exclude=None, dst_exclude=None):
    now = datetime.now(timezone.utc)
    if args.end_date:
        end_date = parse_when(args.end_date, end_of_day=True)
    else:
        end_date = now.strftime("%Y-%m-%dT%H:%M:%SZ")

    if args.start_date:
        start_date = parse_when(args.start_date, end_of_day=False)
    else:
        days = args.days
        hours = args.hours
        minutes = args.minutes
        if days is None and hours is None and minutes is None:
            days, hours, minutes = 0, 0, 15
        else:
            days = 0 if days is None else days
            hours = 0 if hours is None else hours
            minutes = 0 if minutes is None else minutes
        if days < 0 or hours < 0 or minutes < 0:
            raise SystemExit("--days, --hours, and --minutes must be >= 0")
        if days == 0 and hours == 0 and minutes == 0:
            raise SystemExit("lookback must be at least 1 minute, 1 hour, or 1 day")
        start_date = (
            now - timedelta(days=days, hours=hours, minutes=minutes)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")

    src_include = list(src_include or [])
    dst_include = list(dst_include or [])
    src_exclude = list(src_exclude or [])
    dst_exclude = list(dst_exclude or [])
    query_op = choose_query_op(args, src_include, dst_include)

    return {
        "query_name": args.query_name,
        "start_date": start_date,
        "end_date": end_date,
        "sources": {
            "include": include_block(src_include),
            "exclude": exclude_block(src_exclude),
        },
        "destinations": {
            "include": include_block(dst_include),
            "exclude": exclude_block(dst_exclude),
        },
        "services": {
            "include": parse_service_list(getattr(args, "service", None)),
            "exclude": parse_service_list(getattr(args, "exclude_service", None)),
        },
        "sources_destinations_query_op": query_op,
        "policy_decisions": parse_policy_decisions(
            args.policy_decisions, args.include_allowed
        ),
        "max_results": args.max_results,
        "exclude_workloads_from_ip_list_query": True,
    }


def load_query_payload(text):
    """Parse a full Explorer query copied from the PCE UI.

    The value must be one JSON object. It is posted as-is, except the UI
    ``query`` block, which the async traffic API rejects.
    """
    raw = (text or "").strip()
    if not raw:
        raise SystemExit("Query payload is empty.")
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SystemExit("Query payload is not valid JSON: {}".format(exc))
    if not isinstance(payload, dict):
        raise SystemExit(
            "Query payload must be a JSON object, not {}.".format(
                type(payload).__name__
            )
        )
    return payload


def prepare_async_query_payload(payload):
    """Return a payload the async traffic query endpoint will accept.

    The PCE UI adds a ``query`` block such as ``op_service``. The
    ``traffic_flows/async_queries`` schema rejects that property. The service
    include and exclude lists already carry the same port, protocol, and
    process, so the block is removed before the POST.
    """
    if not isinstance(payload, dict) or "query" not in payload:
        return payload
    cleaned = dict(payload)
    cleaned.pop("query", None)
    log(
        "Removed the PCE UI query block. The async traffic API does not "
        "accept the query property. Services include and exclude are unchanged."
    )
    return cleaned


def with_pair_query_name(payload, prefix):
    """Give one side of a dual query its own PCE query name.

    ``prefix`` is ``query1`` or ``query2``. The same pasted name on both
    sides still produces two different job names.
    """
    if not prefix or not isinstance(payload, dict):
        return payload
    updated = dict(payload)
    base = str(updated.get("query_name") or "async_traffic_report").strip()
    base = base or "async_traffic_report"
    suffix = "_{}".format(prefix)
    if not base.endswith(suffix):
        updated["query_name"] = base + suffix
    return updated


def result_file_stem(filename, prefix=""):
    """Result file stem. A dual-query prefix is placed in front of the name."""
    stem = os.path.splitext(filename or "traffic_query.json")[0]
    if prefix:
        return "{}_{}".format(prefix, stem)
    return stem


def load_payload_file(path):
    with open(path, "r", encoding="utf-8") as handle:
        raw = handle.read()
    try:
        return load_query_payload(raw)
    except SystemExit as exc:
        raise SystemExit("--payload-file {}: {}".format(path, exc))


def parse_payload_when(value):
    """Parse a start_date/end_date from a query payload into UTC datetime."""
    if not value:
        return None
    return datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(
        timezone.utc
    )


def format_payload_when(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _when_text(value):
    if value is None or value == "":
        return ""
    if hasattr(value, "strftime"):
        try:
            return format_payload_when(value)
        except Exception:
            return str(value)
    return str(value)


def _duration_sec(started_at, finished_at):
    if not started_at or not finished_at:
        return None
    try:
        start = parse_payload_when(started_at)
        end = parse_payload_when(finished_at)
    except Exception:
        return None
    if not start or not end:
        return None
    return max(0, int((end - start).total_seconds()))


def build_thread_event(
    name,
    status,
    window_start=None,
    window_end=None,
    started_at=None,
    finished_at=None,
    rows=None,
    detail=None,
    thread_id=None,
    http_status=None,
    phase=None,
):
    """One Explorer window worker for the Traffic Query thread table."""
    started = started_at or utc_now_iso()
    finished = finished_at or ""
    if status != "running" and not finished:
        finished = utc_now_iso()
    return {
        "id": thread_id or name,
        "name": name,
        "status": status,
        "window_start": _when_text(window_start),
        "window_end": _when_text(window_end),
        "started_at": started,
        "finished_at": finished,
        "duration_sec": _duration_sec(started, finished),
        "rows": 0 if rows is None else int(rows),
        "detail": detail or "",
        "http_status": "" if http_status is None else str(http_status),
        "phase": "" if phase is None else str(phase),
    }


def _query_trace_tracker(on_change=None):
    """Track latest HTTP code and Explorer stage; call ``on_change(held)`` on change."""
    held = {"http_status": "", "phase": ""}

    def on_http(value):
        text = str(value or "").strip()
        if not text or held["http_status"] == text:
            return
        held["http_status"] = text
        if on_change:
            on_change(held)

    def on_phase(value):
        text = str(value or "").strip()
        if not text or held["phase"] == text:
            return
        held["phase"] = text
        if on_change:
            on_change(held)

    return held, on_http, on_phase


def next_window_bounds(cursor, span_seconds, range_end):
    """Return ``(pce_end, next_cursor)`` with no shared second.

    PCE ``start_date`` / ``end_date`` are inclusive. ``next_cursor`` is the
    first second *not* in this window, or ``range_end`` on the last slice.
    """
    proposed = cursor + timedelta(seconds=span_seconds)
    if proposed >= range_end:
        return range_end, range_end
    pce_end = proposed - timedelta(seconds=1)
    if pce_end < cursor:
        pce_end = cursor
    return pce_end, proposed


def flow_first_detected(flow):
    if not isinstance(flow, dict):
        return None
    timestamps = flow.get("timestamp_range")
    if not isinstance(timestamps, dict):
        return None
    raw = timestamps.get("first_detected")
    if not raw:
        return None
    return parse_payload_when(raw)


def flows_owned_by_window(flows, window_start, exclusive_end, is_first_window):
    """Keep flows whose ``first_detected`` falls in ``[window_start, exclusive_end)``.

    The first window also keeps flows that started before the overall range
    (they have no earlier window in this run).
    """
    kept = []
    for flow in flows or []:
        first = flow_first_detected(flow)
        if first is None:
            kept.append(flow)
            continue
        if window_start <= first < exclusive_end:
            kept.append(flow)
            continue
        if is_first_window and first < window_start:
            kept.append(flow)
    return kept


def flow_dedupe_key(flow):
    """Identity for the same Explorer flow returned by overlapping windows."""
    if not isinstance(flow, dict):
        return ("non-dict", id(flow))
    src = flow.get("src") if isinstance(flow.get("src"), dict) else {}
    dst = flow.get("dst") if isinstance(flow.get("dst"), dict) else {}
    src_wl = src.get("workload") if isinstance(src.get("workload"), dict) else {}
    dst_wl = dst.get("workload") if isinstance(dst.get("workload"), dict) else {}
    service = flow.get("service") if isinstance(flow.get("service"), dict) else {}
    timestamps = (
        flow.get("timestamp_range")
        if isinstance(flow.get("timestamp_range"), dict)
        else {}
    )
    return (
        src.get("ip"),
        src_wl.get("href"),
        dst.get("ip"),
        dst_wl.get("href"),
        destination_fqdn(dst),
        service.get("port"),
        service.get("proto"),
        service.get("process_name"),
        service.get("windows_service_name"),
        flow.get("flow_direction"),
        flow.get("policy_decision"),
        flow.get("draft_policy_decision"),
        flow.get("state"),
        timestamps.get("first_detected"),
        timestamps.get("last_detected"),
        flow.get("num_connections"),
    )


def _stream_window(stream_state, owned):
    """Keep one window's new flows out of the accumulated list.

    The caller spills or displays ``fresh`` and then drops it. ``stream_state``
    remembers dedupe keys and the running count so a long query does not hold
    every window in memory until the end.
    """
    seen = stream_state.setdefault("seen", set())
    fresh = []
    duplicates = int(stream_state.get("duplicates") or 0)
    for flow in owned or []:
        key = flow_dedupe_key(flow)
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        fresh.append(flow)
    stream_state["duplicates"] = duplicates
    stream_state["count"] = int(stream_state.get("count") or 0) + len(fresh)
    return fresh


def _clear_stream_state(stream_state):
    """Drop dedupe keys so a finished query does not keep every flow identity in RAM."""
    if not stream_state:
        return
    seen = stream_state.get("seen")
    if isinstance(seen, set):
        seen.clear()
    stream_state.clear()


def merge_flow_chunks(chunks):
    """Concatenate window results and drop duplicates at split boundaries."""
    merged = []
    seen = set()
    duplicates = 0
    for flow in chunks:
        key = flow_dedupe_key(flow)
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        merged.append(flow)
    return merged, duplicates


def run_traffic_query(
    config,
    session_login_username,
    login_session_token,
    payload,
    timeouts=None,
    cancel_check=None,
    on_job=None,
):
    timeouts = timeouts or {}
    return runTrafficQueryASyncAPI(
        session_login_username,
        login_session_token,
        config["pce_fqdn"],
        config["pce_port"],
        config["api_version"],
        config["org_id"],
        config["api_traffic_query_url"],
        payload,
        config["ssl_verify"],
        async_timeout=timeouts.get("async_timeout"),
        sync_timeout=timeouts.get("sync_timeout"),
        download_timeout=timeouts.get("download_timeout"),
        cancel_check=cancel_check,
        on_job=on_job,
    )


def ensure_long_query_mode(args):
    """Keep the maximum-window cap on a custom payload run.

    ``--long-query`` turns it on. ``--long-query-window`` also turns it on,
    so a payload file does not drop the duration cap. Returns True when
    Dynamic windows must not grow past that cap.
    """
    window = getattr(args, "long_query_window", None)
    if window not in (None, ""):
        args.long_query = True
    return bool(getattr(args, "long_query", False))


def long_query_max_results(args):
    """Max results when a maximum query window duration is set.

    Unset means 200000. This replaces ``max_results`` from a custom query
    payload.
    """
    raw = getattr(args, "max_results", None)
    if raw is None or (isinstance(raw, str) and not str(raw).strip()):
        return DEFAULT_MAX_RESULTS
    try:
        amount = int(raw)
    except (TypeError, ValueError):
        raise SystemExit("--max-results must be an integer.")
    if amount < 0:
        raise SystemExit("--max-results must be >= 0")
    return amount


def apply_long_query_max_results(args, payload):
    """Write the form max-results cap onto ``payload`` and return it."""
    chosen = long_query_max_results(args)
    previous = payload.get("max_results") if isinstance(payload, dict) else None
    if isinstance(payload, dict):
        payload["max_results"] = chosen
    if previous is not None and int(previous) != chosen:
        log(
            "Maximum query window: max results {} from the query replaced with {}.".format(
                previous, chosen
            )
        )
    else:
        log("Maximum query window: max results {}.".format(chosen))
    return chosen


def long_query_window_seconds(days):
    """Seconds of the maximum Dynamic query window. Empty means 7 days."""
    if days is None or (isinstance(days, str) and not str(days).strip()):
        days = DEFAULT_LONG_QUERY_WINDOW_DAYS
    try:
        amount = float(days)
    except (TypeError, ValueError):
        raise SystemExit("Maximum query window duration must be a number of days.")
    if amount <= 0:
        raise SystemExit("Maximum query window duration must be greater than 0 days.")
    return amount * 86400.0


def opening_window_plan(start, end, max_results, max_span_seconds, floor):
    """First Dynamic window size and optional maximum duration.

    The first window is 1 hour (or the minimum window, if larger). When
    ``max_span_seconds`` is set, later windows never grow past that cap,
    and the first window is also clamped to it. ``max_results`` 0 with no
    cap still means one query for the whole range.
    """
    floor = float(floor)
    cap = None
    if max_span_seconds:
        cap = max(float(max_span_seconds), floor)
    if int(max_results or 0) == 0 and cap is None:
        span = max((end - start).total_seconds(), floor)
    else:
        span = max(float(PROBE_SECONDS), floor)
        if cap is not None:
            span = min(span, cap)
    return span, cap


def resolved_min_window_seconds(value):
    """Seconds of the smallest window. Empty means 1 minute."""
    if value is None:
        return float(MIN_SPLIT_SECONDS)
    return float(value)


def smaller_window_seconds(actual_span, floor):
    """Half of ``actual_span``, but never below ``floor``.

    Returns None when that size is not smaller than the window just run.
    """
    actual = float(actual_span)
    nxt = max(actual / 2.0, float(floor))
    if nxt >= actual - 0.5:
        return None
    return nxt


def next_window_from_density(actual_span, count, max_results, floor, cap=None):
    """Size the next slice from this window's flow count.

    Aim at ``TARGET_FILL_RATIO`` of ``max_results``. Empty windows grow
    (double, at least the short-mode probe). Count at or over the cap is
    not handled here; the caller halves those.
    """
    floor = float(floor)
    actual = max(float(actual_span), floor)
    if int(max_results or 0) <= 0:
        nxt = actual
    elif int(count or 0) <= 0:
        nxt = max(actual * 2.0, float(PROBE_SECONDS), floor)
    else:
        nxt = actual * (float(max_results) * TARGET_FILL_RATIO) / float(count)
        nxt = max(nxt, floor)
    if cap is not None:
        nxt = min(nxt, float(cap))
    return nxt


def query_range_progress(
    start,
    end,
    collected_seconds,
    span,
    windows_run,
    floor,
    in_flight=0,
    query_mode=None,
):
    """Approximate completion from collected time versus the requested range."""
    total = 0.0
    if start is not None and end is not None:
        try:
            total = max(0.0, (end - start).total_seconds())
        except TypeError:
            total = 0.0
    collected = max(0.0, min(total, float(collected_seconds or 0)))
    if total <= 0:
        percent = 100.0 if int(windows_run or 0) else 0.0
    else:
        percent = min(100.0, 100.0 * collected / total)
    remaining_seconds = max(0.0, total - collected)
    span = max(float(span or 0), float(floor or MIN_SPLIT_SECONDS))
    remaining_windows = 0
    if remaining_seconds > 0 and span > 0:
        remaining_windows = int(math.ceil(remaining_seconds / span))
    not_requested = max(0, remaining_windows - int(in_flight or 0))
    mode = query_mode or "short"
    return {
        "query_mode": mode,
        "complete_percent": round(percent, 1),
        "windows_run": int(windows_run or 0),
        "windows_remaining": not_requested,
        "windows_total": int(windows_run or 0) + remaining_windows,
        "window_seconds": span,
        "window_label": _format_window_span(span),
        "range_seconds": total,
        "collected_seconds": collected,
        "range_start": format_payload_when(start) if start is not None else None,
        "range_end": format_payload_when(end) if end is not None else None,
    }


def _format_window_span(seconds):
    seconds = max(0.0, float(seconds))
    if seconds >= 86400:
        days = seconds / 86400.0
        if abs(days - round(days)) < 0.05:
            whole = int(round(days))
            return "{} day{}".format(whole, "" if whole == 1 else "s")
        return "{:.1f} days".format(days)
    if seconds < 60:
        return "{:.1f}s".format(seconds)
    minutes = seconds / 60.0
    if minutes < 60:
        return "{:.1f}m".format(minutes)
    return "{:.1f}h".format(minutes / 60.0)


def window_save_directory(config, prefix=""):
    """Directory for this run's per-window JSON files. Created on first save."""
    stem = result_file_stem(
        (config or {}).get("traffic_query_filename") or "traffic_query.json",
        prefix or "",
    )
    return os.path.join(JSON_DIR, "windows", "{}_{}".format(stem, RUN_TOKEN))


def save_window_flows(directory, index, start, end, flows):
    """Write one finished window so the pieces can be combined later."""
    if not directory:
        return None
    os.makedirs(directory, exist_ok=True)
    if start is not None and end is not None:
        label = "{}_{}".format(
            format_payload_when(start).replace(":", ""),
            format_payload_when(end).replace(":", ""),
        )
    else:
        label = "{:03d}_query".format(int(index))
    path = os.path.join(directory, "{}.json".format(label))
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(list(flows or []), handle)
    log(
        "Saved query {} ({} flows) to {}".format(index, len(flows or []), path)
    )
    return path


_query_name_lock = threading.Lock()
_query_name_seq = 0


def next_window_query_name(base_name, start, end):
    """PCE query name for one window. Parallel calls never share a name."""
    global _query_name_seq
    with _query_name_lock:
        _query_name_seq += 1
        sequence = _query_name_seq
    base = str(base_name or "async_traffic_report").strip() or "async_traffic_report"
    return "{}_{}_{}_{}".format(
        base,
        start.strftime("%Y%m%dT%H%M%S"),
        end.strftime("%Y%m%dT%H%M%S"),
        sequence,
    )


def fetch_window(
    config,
    session_login_username,
    login_session_token,
    base_payload,
    start,
    end,
    max_results,
    timeouts=None,
    cancel_check=None,
    on_job=None,
):
    """Issue one PCE traffic query for ``[start, end]``. Returns flows or None."""
    if cancel_check and cancel_check():
        raise TrafficQueryCancelled("Traffic query cancelled")
    payload = copy.deepcopy(base_payload)
    payload["start_date"] = format_payload_when(start)
    payload["end_date"] = format_payload_when(end)
    payload["max_results"] = max_results
    payload["query_name"] = next_window_query_name(
        base_payload.get("query_name"), start, end
    )

    span = _format_window_span((end - start).total_seconds())
    log(
        "Traffic query window {} .. {} (max_results={}, span {}, query_name={})".format(
            payload["start_date"],
            payload["end_date"],
            max_results,
            span,
            payload["query_name"],
        )
    )
    with use_query_window(span, payload["start_date"], payload["end_date"]):
        return run_traffic_query(
            config,
            session_login_username,
            login_session_token,
            payload,
            timeouts,
            cancel_check=cancel_check,
            on_job=on_job,
        )


def _query_window_parallel(
    config,
    session_login_username,
    login_session_token,
    base_payload,
    start,
    end,
    max_results,
    timeouts,
    cancel_check,
    on_job,
    progress_callback,
    initial_span_seconds,
    parallel,
    window_save_dir,
    min_window_seconds=None,
    stream_state=None,
):
    """Run up to ``parallel`` windows at once.

    A killed window shrinks the shared size, and that size is then used for
    every window still to run. Each accepted window is saved immediately.
    """

    def _progress(flow_count, windows_run, status_detail=None, window_flows=None, thread_event=None):
        if not progress_callback:
            return
        payload = {"flow_count": flow_count, "windows_run": windows_run}
        if status_detail:
            payload["status_detail"] = status_detail
        if window_flows:
            payload["window_flows"] = window_flows
        if thread_event:
            payload["thread_event"] = thread_event
        payload.update(
            query_range_progress(
                start,
                end,
                state.get("collected_span"),
                state.get("span"),
                windows_run,
                floor,
                in_flight=len(inflight),
                query_mode="short",
            )
        )
        try:
            progress_callback(payload)
        except Exception as exc:
            log("progress_callback failed: {}".format(exc))

    def _raise_cancelled(chunks, windows_run, truncated_unsplittable):
        raise TrafficQueryCancelled(
            "Traffic query cancelled",
            partial={
                "flows": list(chunks),
                "windows_run": windows_run,
                "truncated_unsplittable": truncated_unsplittable,
            },
        )

    floor = resolved_min_window_seconds(min_window_seconds)
    span, cap = opening_window_plan(
        start, end, max_results, initial_span_seconds, floor
    )
    state = {
        "span": span,
        "cap": cap,
        "sticky": False,
        "probe": cap is None and max_results != 0,
        "kept": [],
        "windows_run": 0,
        "truncated_unsplittable": 0,
        "saved": 0,
        "stop": None,
        "next_thread": 1,
        "collected_span": 0.0,
    }
    pending = [(start, end)]
    inflight = []
    attempts = http_retry_attempts()
    log(
        "Running up to {} traffic queries at the same time. "
        "Starting window {}.".format(parallel, _format_window_span(state["span"]))
    )

    def _limit(span_seconds):
        span_seconds = max(float(span_seconds), floor)
        if state["cap"] is not None:
            span_seconds = min(span_seconds, state["cap"])
        return span_seconds

    def _chunks():
        rows = []
        for _when, flows in sorted(state["kept"], key=lambda item: item[0]):
            rows.extend(flows)
        return rows

    def _save(owned, window_start, window_end):
        if not window_save_dir or stream_state is not None:
            return
        state["saved"] += 1
        save_window_flows(
            window_save_dir, state["saved"], window_start, window_end, owned
        )

    def _take():
        while pending:
            win_start, win_end = pending.pop(0)
            remaining = (win_end - win_start).total_seconds()
            if remaining <= 0:
                continue
            requested = min(state["span"], remaining)
            pce_end, next_cursor = next_window_bounds(win_start, requested, win_end)
            actual = (next_cursor - win_start).total_seconds()
            if actual <= 0:
                continue
            if next_cursor < win_end:
                pending.insert(0, (next_cursor, win_end))
            exclusive = (
                next_cursor if next_cursor < end else end + timedelta(seconds=1)
            )
            return {
                "start": win_start,
                "pce_end": pce_end,
                "next_cursor": next_cursor,
                "actual_span": actual,
                "exclusive_end": exclusive,
                "first": win_start == start,
                "flows": None,
                "killed": False,
                "cancelled": False,
                "error": None,
            }
        return None

    def _worker(job):
        try:
            with use_log_label(job.get("thread_label")):
                with use_http_retry_attempts(attempts):
                    with use_http_status_callback(
                        lambda value, current=job: _note_job_http(current, value),
                        on_phase=lambda value, current=job: _note_job_phase(
                            current, value
                        ),
                    ):
                        job["flows"] = fetch_window(
                            config,
                            session_login_username,
                            login_session_token,
                            base_payload,
                            job["start"],
                            job["pce_end"],
                            max_results,
                            timeouts,
                            cancel_check=cancel_check,
                            on_job=on_job,
                        )
        except TrafficQueryKilled:
            job["killed"] = True
        except TrafficQueryCancelled:
            job["cancelled"] = True
        except Exception as exc:
            job["error"] = exc

    def _kept_count():
        if stream_state is not None:
            return int(stream_state.get("count") or 0)
        return sum(len(rows) for _when, rows in state["kept"])

    def _job_thread_event(job, status, rows=0, detail=""):
        return build_thread_event(
            job.get("thread_label") or "Thread",
            status,
            window_start=job.get("start"),
            window_end=job.get("pce_end"),
            started_at=job.get("started_at"),
            rows=rows,
            detail=detail,
            thread_id=job.get("thread_id"),
            http_status=job.get("http_status") or "",
            phase=job.get("phase") or "",
        )

    def _emit_job_live(job):
        _progress(
            _kept_count(),
            state["windows_run"],
            thread_event=_job_thread_event(
                job, "running", 0, "Fetching Explorer window"
            ),
        )

    def _note_job_http(job, value):
        text = str(value or "").strip()
        if not text or job.get("http_status") == text:
            return
        job["http_status"] = text
        _emit_job_live(job)

    def _note_job_phase(job, value):
        text = str(value or "").strip()
        if not text or job.get("phase") == text:
            return
        job["phase"] = text
        _emit_job_live(job)

    def _accept(job, owned):
        state["windows_run"] += 1
        state["collected_span"] = float(state.get("collected_span") or 0) + float(
            job.get("actual_span") or 0
        )
        if stream_state is not None:
            fresh = _stream_window(stream_state, owned)
            _save(fresh, job["start"], job["pce_end"])
            _progress(
                _kept_count(),
                state["windows_run"],
                window_flows=fresh,
                thread_event=_job_thread_event(
                    job, "completed", len(fresh), "Window collected"
                ),
            )
            job["flows"] = None
            return
        state["kept"].append((job["start"], owned))
        _save(owned, job["start"], job["pce_end"])
        _progress(
            _kept_count(),
            state["windows_run"],
            thread_event=_job_thread_event(
                job, "completed", len(owned or []), "Window collected"
            ),
        )

    def _on_killed(job):
        half = smaller_window_seconds(job["actual_span"], floor)
        if half is None:
            if state["stop"] is None:
                state["stop"] = ValueError(
                    "Traffic query was killed on a {} window and cannot be "
                    "halved below {}.".format(
                        _format_window_span(job["actual_span"]),
                        _format_window_span(floor),
                    )
                )
            return
        if half < state["span"] - 0.5:
            state["span"] = half
        state["cap"] = half if state["cap"] is None else min(state["cap"], half)
        state["span"] = min(state["span"], state["cap"])
        state["sticky"] = True
        state["probe"] = False
        pending.insert(0, (job["start"], job["next_cursor"]))
        message = (
            "Query status killed on a {} window. Later windows stay at {}.".format(
                _format_window_span(job["actual_span"]),
                _format_window_span(state["span"]),
            )
        )
        log(message)
        _progress(
            _kept_count(),
            state["windows_run"],
            message,
            thread_event=_job_thread_event(job, "killed", 0, message),
        )

    def _on_result(job):
        if job.get("cancelled"):
            state["stop"] = "cancel"
            _progress(
                _kept_count(),
                state["windows_run"],
                thread_event=_job_thread_event(job, "cancelled", 0, "Stop requested"),
            )
            return
        if job.get("error") is not None:
            if state["stop"] is None:
                state["stop"] = job["error"]
            _progress(
                _kept_count(),
                state["windows_run"],
                thread_event=_job_thread_event(
                    job, "error", 0, str(job.get("error") or "Window failed")
                ),
            )
            return
        if job.get("killed"):
            _on_killed(job)
            return
        flows = job.get("flows")
        if flows is None:
            state["stop"] = "failed"
            _progress(
                _kept_count(),
                state["windows_run"],
                thread_event=_job_thread_event(job, "error", 0, "Window failed"),
            )
            return
        count = len(flows)
        owned = flows_owned_by_window(
            flows, job["start"], job["exclusive_end"], job["first"]
        )
        if len(owned) != count:
            log(
                "  -> {} flows ({} first detected in this window)".format(
                    count, len(owned)
                )
            )
        else:
            log("  -> {} flows".format(count))
        if max_results == 0 or count < max_results:
            _accept(job, owned)
            actual = job["actual_span"]
            if state["sticky"]:
                return
            if max_results > 0 and actual > 0:
                state["span"] = _limit(
                    next_window_from_density(
                        actual, count, max_results, floor, state["cap"]
                    )
                )
                state["probe"] = False
                if count > 0:
                    log(
                        "  Density {:.1f} flows/min; next window {} "
                        "(aim {:.0f}% of {})".format(
                            count / (actual / 60.0),
                            _format_window_span(state["span"]),
                            TARGET_FILL_RATIO * 100.0,
                            max_results,
                        )
                    )
                else:
                    log(
                        "  Empty window; expanding next to {}".format(
                            _format_window_span(state["span"])
                        )
                    )
            if cancel_check and cancel_check():
                state["stop"] = "cancel"
            return
        half = smaller_window_seconds(job["actual_span"], floor)
        if half is None:
            log(
                "  WARNING: {} window returned {} flows (>= max_results={}). "
                "Not splitting below {}; this slice may be missing flows.".format(
                    _format_window_span(job["actual_span"]),
                    count,
                    max_results,
                    _format_window_span(floor),
                )
            )
            _accept(job, owned)
            state["truncated_unsplittable"] += 1
            state["span"] = floor
            state["probe"] = False
            return
        state["span"] = half
        if state["sticky"]:
            state["cap"] = half
            state["span"] = min(state["span"], state["cap"])
        state["probe"] = False
        state["windows_run"] += 1
        pending.insert(0, (job["start"], job["next_cursor"]))
        log(
            "  Truncated at {} flows; halving window to {}".format(
                count, _format_window_span(state["span"])
            )
        )
        _progress(
            _kept_count(),
            state["windows_run"],
            thread_event=_job_thread_event(
                job,
                "truncated",
                count,
                "Hit max results; retrying a smaller window",
            ),
        )

    def _wait_one():
        while inflight:
            for index, (thread, job) in enumerate(inflight):
                if not thread.is_alive():
                    return inflight.pop(index)
            inflight[0][0].join(0.2)
        return None

    while pending or inflight:
        if state["stop"] != "cancel":
            while pending and len(inflight) < parallel and state["stop"] is None:
                if cancel_check and cancel_check():
                    state["stop"] = "cancel"
                    break
                job = _take()
                if job is None:
                    break
                job["thread_label"] = "Thread {}".format(state["next_thread"])
                job["thread_id"] = job["thread_label"]
                job["started_at"] = utc_now_iso()
                job["phase"] = "requested"
                state["next_thread"] += 1
                thread = threading.Thread(
                    target=_worker, args=(job,), name=job["thread_label"]
                )
                thread.start()
                inflight.append((thread, job))
                _progress(
                    _kept_count(),
                    state["windows_run"],
                    thread_event=_job_thread_event(
                        job, "running", 0, "Fetching Explorer window"
                    ),
                )
        if not inflight:
            break
        waited = _wait_one()
        if waited is None:
            break
        _thread, job = waited
        with use_log_label(job.get("thread_label")):
            if state["stop"] not in (None, "cancel"):
                if not job.get("killed") and not job.get("error") and job.get("flows"):
                    owned = flows_owned_by_window(
                        job["flows"], job["start"], job["exclusive_end"], job["first"]
                    )
                    if max_results == 0 or len(job["flows"]) < max_results:
                        _accept(job, owned)
                job["flows"] = None
                continue
            _on_result(job)
            job["flows"] = None

    chunks = _chunks()
    if state["stop"] == "cancel" or (cancel_check and cancel_check()):
        _raise_cancelled(
            chunks, state["windows_run"], state["truncated_unsplittable"]
        )
    if isinstance(state["stop"], BaseException):
        raise state["stop"]
    if state["stop"] == "failed":
        return None, state["windows_run"], state["truncated_unsplittable"]
    return chunks, state["windows_run"], state["truncated_unsplittable"]


def query_window(
    config,
    session_login_username,
    login_session_token,
    base_payload,
    start,
    end,
    max_results,
    timeouts=None,
    cancel_check=None,
    on_job=None,
    progress_callback=None,
    initial_span_seconds=None,
    parallel=1,
    window_save_dir=None,
    min_window_seconds=None,
    stream_state=None,
):
    """Walk ``[start, end]`` in density-sized windows.

    Dynamic query mode starts at 1 hour. ``initial_span_seconds`` is an
    optional maximum duration: later windows never grow past it. Its flow
    count sizes the next duration toward 85% of ``max_results``. A
    truncated window is halved and retried
    from the same cursor (truncated rows are discarded) down to the minimum
    window, not to 1 second. A killed window is halved the same way, and that smaller
    size is kept for the rest of the run. Each good window updates the
    duration so the next query fills close to ``max_results``, unless a
    killed query has fixed the size. Adjacent windows do not share a second;
    each flow is kept only in the window of its ``first_detected``.

    ``max_results`` 0 means no flow cap. Without a maximum window a single
    query is run and never split, unless the PCE kills it. With one, the
    period is walked in Dynamic windows that never grow past that size.
    ``parallel`` above 1 runs that many windows at the same time.
    Returns ``(flows, windows_run, truncated_unsplittable)``.
    """
    parallel = max(1, int(parallel or 1))
    if parallel > 1:
        return _query_window_parallel(
            config,
            session_login_username,
            login_session_token,
            base_payload,
            start,
            end,
            max_results,
            timeouts,
            cancel_check,
            on_job,
            progress_callback,
            initial_span_seconds,
            parallel,
            window_save_dir,
            min_window_seconds,
            stream_state,
        )

    def _progress(flow_count, windows_run, status_detail=None, window_flows=None, thread_event=None):
        if not progress_callback:
            return
        payload = {"flow_count": flow_count, "windows_run": windows_run}
        if status_detail:
            payload["status_detail"] = status_detail
        if window_flows:
            payload["window_flows"] = window_flows
        if thread_event:
            payload["thread_event"] = thread_event
        payload.update(
            query_range_progress(
                start,
                end,
                plan.get("collected_span"),
                plan.get("span"),
                windows_run,
                floor,
                in_flight=int(plan.get("in_flight") or 0),
                query_mode="short",
            )
        )
        try:
            progress_callback(payload)
        except Exception as exc:
            log("progress_callback failed: {}".format(exc))

    def _raise_cancelled(chunks, windows_run, truncated_unsplittable):
        raise TrafficQueryCancelled(
            "Traffic query cancelled",
            partial={
                "flows": list(chunks),
                "windows_run": windows_run,
                "truncated_unsplittable": truncated_unsplittable,
            },
        )

    saved_index = 0

    def _save(owned, window_start, window_end):
        nonlocal saved_index
        if not window_save_dir or stream_state is not None:
            return
        saved_index += 1
        save_window_flows(
            window_save_dir, saved_index, window_start, window_end, owned
        )

    def _killed_message(actual_span, halved):
        return (
            "Query status killed on a {} window. Later windows stay at {}.".format(
                _format_window_span(actual_span),
                _format_window_span(halved),
            )
        )

    floor = resolved_min_window_seconds(min_window_seconds)
    opening_span, window_cap = opening_window_plan(
        start, end, max_results, initial_span_seconds, floor
    )
    plan = {
        "collected_span": 0.0,
        "span": opening_span,
        "in_flight": 0,
    }

    if max_results == 0 and window_cap is None:
        if cancel_check and cancel_check():
            _raise_cancelled([], 0, 0)
        started = utc_now_iso()

        def _emit_trace(trace):
            _progress(
                0,
                0,
                thread_event=build_thread_event(
                    "Thread 1",
                    "running",
                    window_start=start,
                    window_end=end,
                    started_at=started,
                    detail="Fetching Explorer window",
                    http_status=trace.get("http_status") or "",
                    phase=trace.get("phase") or "",
                ),
            )

        last_trace, on_http, on_phase = _query_trace_tracker(_emit_trace)
        last_trace["phase"] = "requested"
        _progress(
            0,
            0,
            thread_event=build_thread_event(
                "Thread 1",
                "running",
                window_start=start,
                window_end=end,
                started_at=started,
                detail="Fetching Explorer window",
                phase="requested",
            ),
        )
        try:
            with use_http_status_callback(on_http, on_phase=on_phase):
                flows = fetch_window(
                    config,
                    session_login_username,
                    login_session_token,
                    base_payload,
                    start,
                    end,
                    max_results,
                    timeouts,
                    cancel_check=cancel_check,
                    on_job=on_job,
                )
        except TrafficQueryCancelled:
            _progress(
                0,
                0,
                thread_event=build_thread_event(
                    "Thread 1",
                    "cancelled",
                    window_start=start,
                    window_end=end,
                    started_at=started,
                    detail="Stop requested",
                    http_status=last_trace["http_status"],
                    phase=last_trace["phase"],
                ),
            )
            _raise_cancelled([], 0, 0)
        except TrafficQueryKilled:
            whole = (end - start).total_seconds()
            half = smaller_window_seconds(whole, floor)
            _progress(
                0,
                0,
                thread_event=build_thread_event(
                    "Thread 1",
                    "killed",
                    window_start=start,
                    window_end=end,
                    started_at=started,
                    detail=_killed_message(whole, half) if half is not None else "Query killed",
                    http_status=last_trace["http_status"],
                    phase=last_trace["phase"],
                ),
            )
            if half is None:
                raise ValueError(
                    "Traffic query was killed on a {} window and cannot be "
                    "halved below {}.".format(
                        _format_window_span(whole),
                        _format_window_span(floor),
                    )
                )
            log(_killed_message(whole, half))
            return query_window(
                config,
                session_login_username,
                login_session_token,
                base_payload,
                start,
                end,
                max_results,
                timeouts,
                cancel_check=cancel_check,
                on_job=on_job,
                progress_callback=progress_callback,
                initial_span_seconds=half,
                parallel=parallel,
                window_save_dir=window_save_dir,
                min_window_seconds=floor,
                stream_state=stream_state,
            )
        if flows is None:
            _progress(
                0,
                0,
                thread_event=build_thread_event(
                    "Thread 1",
                    "error",
                    window_start=start,
                    window_end=end,
                    started_at=started,
                    detail="Window failed",
                    http_status=last_trace["http_status"],
                    phase=last_trace["phase"],
                ),
            )
            return None, 0, 0
        log("  -> {} flows".format(len(flows)))
        _save(flows, start, end)
        plan["collected_span"] = (end - start).total_seconds()
        plan["in_flight"] = 0
        if stream_state is not None:
            fresh = _stream_window(stream_state, flows)
            _progress(
                int(stream_state.get("count") or 0),
                1,
                window_flows=fresh,
                thread_event=build_thread_event(
                    "Thread 1",
                    "completed",
                    window_start=start,
                    window_end=end,
                    started_at=started,
                    rows=len(fresh),
                    detail="Window collected",
                    http_status=last_trace["http_status"],
                    phase=last_trace["phase"],
                ),
            )
            return [], 1, 0
        _progress(
            len(flows),
            1,
            thread_event=build_thread_event(
                "Thread 1",
                "completed",
                window_start=start,
                window_end=end,
                started_at=started,
                rows=len(flows),
                detail="Window collected",
                http_status=last_trace["http_status"],
                    phase=last_trace["phase"],
            ),
        )
        return flows, 1, 0

    chunks = []
    windows_run = 0
    truncated_unsplittable = 0
    cursor = start

    def _kept_count():
        if stream_state is not None:
            return int(stream_state.get("count") or 0)
        return len(chunks)

    def _keep(owned, status_detail=None, thread_event=None):
        if stream_state is None:
            chunks.extend(owned)
            _progress(len(chunks), windows_run, status_detail, thread_event=thread_event)
            return
        fresh = _stream_window(stream_state, owned)
        if thread_event is not None:
            thread_event = dict(thread_event)
            thread_event["rows"] = len(fresh)
        _progress(
            int(stream_state.get("count") or 0),
            windows_run,
            status_detail,
            window_flows=fresh,
            thread_event=thread_event,
        )
    next_span = opening_span
    is_probe = window_cap is None
    range_window = 1
    attempt = 1

    def _limit_span(span):
        span = max(float(span), floor)
        if window_cap is not None:
            span = min(span, window_cap)
        return span

    while cursor < end:
        if cancel_check and cancel_check():
            _raise_cancelled(chunks, windows_run, truncated_unsplittable)
        remaining = (end - cursor).total_seconds()
        if remaining <= 0:
            break
        span = min(next_span, remaining)
        pce_end, next_cursor = next_window_bounds(cursor, span, end)
        actual_span = (next_cursor - cursor).total_seconds()
        if actual_span <= 0:
            break
        exclusive_end = (
            next_cursor
            if next_cursor < end
            else end + timedelta(seconds=1)
        )
        is_first_window = cursor == start
        cap_note = ""
        if window_cap is not None:
            cap_note = "maximum window {}, ".format(_format_window_span(window_cap))
        status = (
            "Dynamic query mode: window {}{} ({}this slice {}). {} .. {}".format(
                range_window,
                "" if attempt == 1 else ", attempt {}".format(attempt),
                cap_note,
                _format_window_span(actual_span),
                format_payload_when(cursor),
                format_payload_when(pce_end),
            )
        )
        log(status)
        plan["span"] = next_span
        plan["in_flight"] = 1
        thread_name = "Thread {}".format(range_window)
        if attempt > 1:
            thread_name = "{} attempt {}".format(thread_name, attempt)
        thread_started = utc_now_iso()

        def _emit_trace(trace):
            _progress(
                _kept_count(),
                windows_run,
                thread_event=build_thread_event(
                    thread_name,
                    "running",
                    window_start=cursor,
                    window_end=pce_end,
                    started_at=thread_started,
                    detail="Fetching Explorer window",
                    http_status=trace.get("http_status") or "",
                    phase=trace.get("phase") or "",
                ),
            )

        last_trace, on_http, on_phase = _query_trace_tracker(_emit_trace)
        last_trace["phase"] = "requested"
        _progress(
            _kept_count(),
            windows_run,
            status,
            thread_event=build_thread_event(
                thread_name,
                "running",
                window_start=cursor,
                window_end=pce_end,
                started_at=thread_started,
                detail="Fetching Explorer window",
                phase="requested",
            ),
        )

        try:
            with use_http_status_callback(on_http, on_phase=on_phase):
                flows = fetch_window(
                    config,
                    session_login_username,
                    login_session_token,
                    base_payload,
                    cursor,
                    pce_end,
                    max_results,
                    timeouts,
                    cancel_check=cancel_check,
                    on_job=on_job,
                )
        except TrafficQueryCancelled:
            _progress(
                _kept_count(),
                windows_run,
                thread_event=build_thread_event(
                    thread_name,
                    "cancelled",
                    window_start=cursor,
                    window_end=pce_end,
                    started_at=thread_started,
                    detail="Stop requested",
                    http_status=last_trace["http_status"],
                    phase=last_trace["phase"],
                ),
            )
            _raise_cancelled(chunks, windows_run, truncated_unsplittable)
        except TrafficQueryKilled:
            next_span = smaller_window_seconds(actual_span, floor)
            killed_detail = _killed_message(actual_span, next_span) if next_span is not None else "Query killed"
            _progress(
                _kept_count(),
                windows_run,
                killed_detail,
                thread_event=build_thread_event(
                    thread_name,
                    "killed",
                    window_start=cursor,
                    window_end=pce_end,
                    started_at=thread_started,
                    detail=killed_detail,
                    http_status=last_trace["http_status"],
                    phase=last_trace["phase"],
                ),
            )
            if next_span is None:
                raise ValueError(
                    "Traffic query was killed on a {} window and cannot be "
                    "halved below {}.".format(
                        _format_window_span(actual_span),
                        _format_window_span(floor),
                    )
                )
            window_cap = next_span
            log(_killed_message(actual_span, next_span))
            plan["in_flight"] = 0
            plan["span"] = next_span
            is_probe = False
            attempt += 1
            continue
        windows_run += 1
        plan["in_flight"] = 0
        if flows is None:
            _progress(
                _kept_count(),
                windows_run,
                thread_event=build_thread_event(
                    thread_name,
                    "error",
                    window_start=cursor,
                    window_end=pce_end,
                    started_at=thread_started,
                    detail="Window failed",
                    http_status=last_trace["http_status"],
                    phase=last_trace["phase"],
                ),
            )
            return None, windows_run, truncated_unsplittable

        count = len(flows)
        owned = flows_owned_by_window(
            flows, cursor, exclusive_end, is_first_window
        )
        if len(owned) != count:
            log(
                "  -> {} flows ({} first detected in this window)".format(
                    count, len(owned)
                )
            )
        else:
            log("  -> {} flows".format(count))

        if max_results == 0 or count < max_results:
            _save(owned, cursor, pce_end)
            plan["collected_span"] = float(plan.get("collected_span") or 0) + float(
                actual_span
            )
            _keep(
                owned,
                thread_event=build_thread_event(
                    thread_name,
                    "completed",
                    window_start=cursor,
                    window_end=pce_end,
                    started_at=thread_started,
                    rows=len(owned or []),
                    detail="Window collected",
                    http_status=last_trace["http_status"],
                    phase=last_trace["phase"],
                ),
            )
            if max_results > 0 and actual_span > 0:
                next_span = _limit_span(
                    next_window_from_density(
                        actual_span, count, max_results, floor, window_cap
                    )
                )
                plan["span"] = next_span
                if count > 0:
                    log(
                        "  Density {:.1f} flows/min; next window {} "
                        "(aim {:.0f}% of {})".format(
                            count / (actual_span / 60.0),
                            _format_window_span(next_span),
                            TARGET_FILL_RATIO * 100.0,
                            max_results,
                        )
                    )
                else:
                    log(
                        "  Empty window; expanding next to {}".format(
                            _format_window_span(next_span)
                        )
                    )
            else:
                next_span = _limit_span(window_cap or actual_span)
            cursor = next_cursor
            is_probe = False
            range_window += 1
            attempt = 1
            continue

        next_span = smaller_window_seconds(actual_span, floor)
        if next_span is None:
            log(
                "  WARNING: {} window returned {} flows (>= max_results={}). "
                "Not splitting below {}; this slice may be missing flows.".format(
                    _format_window_span(actual_span),
                    count,
                    max_results,
                    _format_window_span(floor),
                )
            )
            _save(owned, cursor, pce_end)
            truncated_unsplittable += 1
            plan["collected_span"] = float(plan.get("collected_span") or 0) + float(
                actual_span
            )
            _keep(
                owned,
                thread_event=build_thread_event(
                    thread_name,
                    "completed",
                    window_start=cursor,
                    window_end=pce_end,
                    started_at=thread_started,
                    rows=len(owned or []),
                    detail="Window collected",
                    http_status=last_trace["http_status"],
                    phase=last_trace["phase"],
                ),
            )
            cursor = next_cursor
            next_span = floor
            plan["span"] = next_span
            is_probe = False
            range_window += 1
            attempt = 1
            continue
        log(
            "  Truncated at {} flows; halving window to {}".format(
                count, _format_window_span(next_span)
            )
        )
        _progress(
            _kept_count(),
            windows_run,
            thread_event=build_thread_event(
                thread_name,
                "truncated",
                window_start=cursor,
                window_end=pce_end,
                started_at=thread_started,
                rows=count,
                detail="Hit max results; retrying a smaller window",
                http_status=last_trace["http_status"],
                    phase=last_trace["phase"],
            ),
        )
        is_probe = False
        attempt += 1

    if cancel_check and cancel_check():
        _raise_cancelled(chunks, windows_run, truncated_unsplittable)
    return chunks, windows_run, truncated_unsplittable


def run_payload_pair(args):
    """Run two pasted Explorer queries at the same time."""
    first = copy.copy(args)
    second = copy.copy(args)
    first.payload_file_2 = ""
    first.result_prefix = "query1"
    second.payload_file = args.payload_file_2
    second.payload_file_2 = ""
    second.result_prefix = "query2"
    codes = {}

    def _run(key, one):
        log("Starting {}.".format(key))
        try:
            codes[key] = run_traffic_report(one)
        except SystemExit as exc:
            log("{} failed: {}".format(key, exc))
            codes[key] = 1
        except Exception as exc:
            log("{} failed: {}".format(key, exc))
            codes[key] = 1

    threads = [
        threading.Thread(target=_run, args=("query1", first), name="query1"),
        threading.Thread(target=_run, args=("query2", second), name="query2"),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if codes.get("query1") == 0 and codes.get("query2") == 0:
        return 0
    return 1


def main(argv=None):
    args = parse_args(argv)
    try:
        if args.payload_file and args.payload_file_2:
            return run_payload_pair(args)
        if args.payload_file_2 and not args.payload_file:
            args.payload_file = args.payload_file_2
            args.payload_file_2 = ""
        return run_traffic_report(args)
    finally:
        cleanup_tracked_temp_files(args.cleanup_temp)


def execute_traffic_query(
    args, cancel_check=None, on_job=None, progress_callback=None
):
    """Run the Explorer query and return flows plus UI metadata.

    Raises ``SystemExit`` for invalid inputs (same as the CLI),
    ``ValueError`` when authentication or the PCE query fails, and
    ``TrafficQueryCancelled`` when ``cancel_check`` fires (partial result
    attached when any windows completed).
    """
    timeouts = {
        "async_timeout": args.async_timeout,
        "sync_timeout": args.sync_timeout,
        "download_timeout": args.download_timeout,
    }

    def _note(message, flow_count=0, windows_run=0):
        log(message)
        if not progress_callback:
            return
        try:
            progress_callback(
                {
                    "status_detail": message,
                    "flow_count": flow_count,
                    "windows_run": windows_run,
                }
            )
        except Exception as exc:
            log("progress_callback failed: {}".format(exc))

    def _setup(phase, detail):
        log(detail)
        if not progress_callback:
            return
        try:
            progress_callback(
                {
                    "status_detail": detail,
                    "thread_event": build_thread_event(
                        "Setup",
                        "running",
                        detail=detail,
                        thread_id="setup",
                        phase=phase,
                    ),
                }
            )
        except Exception as exc:
            log("progress_callback failed: {}".format(exc))

    def _finish_setup(detail="Starting Explorer windows"):
        if not progress_callback:
            return
        try:
            progress_callback(
                {
                    "status_detail": detail,
                    "thread_event": build_thread_event(
                        "Setup",
                        "completed",
                        detail=detail,
                        thread_id="setup",
                        phase="query_completed",
                    ),
                }
            )
        except Exception as exc:
            log("progress_callback failed: {}".format(exc))

    if cancel_check and cancel_check():
        raise TrafficQueryCancelled("Traffic query cancelled")

    _setup("requested", "Signing in to the PCE")
    config = get_credentials_and_config()
    session_login_username, login_session_token, base_api_url = (
        authenticate_and_get_tokens(config)
    )
    if not all([session_login_username, login_session_token, base_api_url]):
        raise ValueError("Authentication failed")

    if cancel_check and cancel_check():
        raise TrafficQueryCancelled("Traffic query cancelled")

    extra_label_keys = set()
    explicit_payload = bool(getattr(args, "payload_file", None))
    if explicit_payload:
        _setup("waiting", "Reading the Explorer query")
        payload = load_payload_file(args.payload_file)
        if ensure_long_query_mode(args):
            log(
                "Maximum query window {}. "
                "Dynamic query mode still starts at 1 hour and will not "
                "grow past that cap. The custom query is kept and split "
                "across its start and end.".format(
                    _format_window_span(
                        long_query_window_seconds(
                            getattr(args, "long_query_window", None)
                        )
                    )
                )
            )
    else:
        src_include_f, dst_include_f, src_exclude_f, dst_exclude_f = (
            side_label_filters(args)
        )
        prefetched_labels = None
        prefetched_groups = None
        prefetched_ip_lists = None
        prefetched_workloads = None
        if bare_names_present(args):
            if cancel_check and cancel_check():
                raise TrafficQueryCancelled("Traffic query cancelled")
            prefetched_labels = fetch_labels(
                config, session_login_username, login_session_token, timeouts
            )
            prefetched_groups = fetch_label_groups(
                config, session_login_username, login_session_token, timeouts
            )
            prefetched_ip_lists = fetch_ip_lists(
                config, session_login_username, login_session_token, timeouts
            )
            prefetched_workloads = fetch_workloads(
                config, session_login_username, login_session_token, timeouts
            )
            name_src, name_dst, name_src_ex, name_dst_ex = name_filters(
                args,
                prefetched_labels,
                prefetched_groups,
                prefetched_ip_lists,
                prefetched_workloads,
            )
            src_include_f = src_include_f + name_src
            dst_include_f = dst_include_f + name_dst
            src_exclude_f = src_exclude_f + name_src_ex
            dst_exclude_f = dst_exclude_f + name_dst_ex
        src_include = []
        dst_include = []
        src_exclude = []
        dst_exclude = []
        all_filters = (
            src_include_f + dst_include_f + src_exclude_f + dst_exclude_f
        )
        name_filters_only = split_address_filters(all_filters)[0]
        resolved = {}
        if name_filters_only:
            if cancel_check and cancel_check():
                raise TrafficQueryCancelled("Traffic query cancelled")
            resolved, labels = resolve_label_hrefs(
                config,
                session_login_username,
                login_session_token,
                name_filters_only,
                timeouts,
                labels=prefetched_labels,
                groups=prefetched_groups,
                ip_lists=prefetched_ip_lists,
                workloads=prefetched_workloads,
            )
            extra_label_keys = label_keys_from_collection(labels)
            for item in resolved.values():
                for ref in item["refs"]:
                    label_key = (ref.get("label") or {}).get("key")
                    if label_key:
                        extra_label_keys.add(label_key)
        if all_filters:
            src_include = include_with_addresses(src_include_f, resolved)
            dst_include = include_with_addresses(dst_include_f, resolved)
            src_exclude = exclude_with_addresses(src_exclude_f, resolved)
            dst_exclude = exclude_with_addresses(dst_exclude_f, resolved)
        service_tokens = list(getattr(args, "service", None) or [])
        exclude_service_tokens = list(getattr(args, "exclude_service", None) or [])
        if service_tokens_need_catalog(service_tokens + exclude_service_tokens):
            if cancel_check and cancel_check():
                raise TrafficQueryCancelled("Traffic query cancelled")
            service_catalog = fetch_services(
                config, session_login_username, login_session_token, timeouts
            )
            args.service = expand_service_tokens(service_tokens, service_catalog)
            args.exclude_service = expand_service_tokens(
                exclude_service_tokens, service_catalog
            )
        payload = build_payload(
            args, src_include, dst_include, src_exclude, dst_exclude
        )

    payload = prepare_async_query_payload(payload)
    payload = with_pair_query_name(payload, getattr(args, "result_prefix", "") or "")
    log("Traffic query payload:")
    log(json.dumps(payload, indent=2))

    log(
        "Timeouts: sync={}s  async={}s  download={}s (0 = no limit)".format(
            args.sync_timeout, args.async_timeout, args.download_timeout
        )
    )

    if cancel_check and cancel_check():
        raise TrafficQueryCancelled("Traffic query cancelled")

    _setup("waiting", "Loading label names")
    dimension_map = fetch_label_dimension_map(
        config,
        session_login_username,
        login_session_token,
        sync_timeout=args.sync_timeout,
    )

    start = parse_payload_when(payload.get("start_date"))
    end = parse_payload_when(payload.get("end_date"))
    long_query = ensure_long_query_mode(args)
    if long_query:
        max_results = apply_long_query_max_results(args, payload)
    elif "max_results" in payload and payload["max_results"] is not None:
        max_results = int(payload["max_results"])
    else:
        max_results = int(args.max_results)
    if max_results < 0:
        raise SystemExit("--max-results must be >= 0")
    initial_span = None
    if long_query:
        initial_span = long_query_window_seconds(
            getattr(args, "long_query_window", None)
        )

    def _finalize(flows, windows_run, truncated_unsplittable, duplicates, cancelled=False):
        if cancel_check and cancel_check() and not cancelled:
            cancelled = True
        iplist_index = None
        if flows and not cancelled:
            iplist_index = fetch_ip_list_index(
                config,
                session_login_username,
                login_session_token,
                sync_timeout=args.sync_timeout,
            )
            if cancel_check and cancel_check():
                cancelled = True
        result = {
            "flows": flows or [],
            "payload": payload,
            "extra_label_keys": extra_label_keys,
            "dimension_map": dimension_map,
            "iplist_index": iplist_index,
            "windows_run": windows_run,
            "duplicates": duplicates,
            "truncated_unsplittable": truncated_unsplittable,
            "max_results": max_results,
            "config": config,
            "cancelled": cancelled,
        }
        if cancelled:
            raise TrafficQueryCancelled("Traffic query cancelled", partial=result)
        return result

    stream_state = None
    if getattr(args, "stream_windows", False):
        stream_state = {"count": 0, "duplicates": 0, "seen": set()}

    def emit_progress(payload):
        if not progress_callback:
            return
        try:
            if isinstance(payload, dict) and payload.get("window_flows") is not None:
                payload = dict(payload)
                payload.setdefault("dimension_map", dimension_map)
                payload.setdefault("extra_label_keys", list(extra_label_keys))
            progress_callback(payload)
        except Exception as exc:
            log("progress_callback failed: {}".format(exc))

    def _merged(raw_flows):
        if stream_state is not None:
            return [], int(stream_state.get("duplicates") or 0)
        return merge_flow_chunks(raw_flows)

    def _done(flows, windows_run, truncated_unsplittable, duplicates, cancelled=False):
        result = _finalize(
            flows, windows_run, truncated_unsplittable, duplicates, cancelled=cancelled
        )
        if stream_state is not None:
            result["streamed"] = True
            result["flow_count"] = int(stream_state.get("count") or 0)
            result["duplicates"] = int(stream_state.get("duplicates") or 0)
            result["flows"] = []
        _clear_stream_state(stream_state)
        return result

    floor = resolved_min_window_seconds(getattr(args, "minimum_window", None))
    if initial_span is not None and floor > float(initial_span) + 0.5:
        raise SystemExit(
            "Minimum window {} is larger than the maximum query window {}.".format(
                _format_window_span(floor),
                _format_window_span(initial_span),
            )
        )
    parallel = max(1, int(getattr(args, "parallel_queries", 1) or 1))
    save_dir = window_save_directory(
        config, getattr(args, "result_prefix", "") or ""
    )
    log(
        "Each successful query window is saved as JSON under {}".format(save_dir)
    )
    if parallel > 1:
        log("Parallel queries: {}.".format(parallel))
    log("Minimum window: {}.".format(_format_window_span(floor)))

    try:
        if start is None or end is None:
            if long_query:
                _note(
                    "Maximum query window {}. "
                    "The query has no start_date and end_date, so it runs once.".format(
                        _format_window_span(initial_span)
                    )
                )
            elif explicit_payload:
                _note(
                    "Running the supplied query payload as-is "
                    "(no time range to split)."
                )
            else:
                _note(
                    "Payload has no start_date/end_date; running a single query."
                )
            _finish_setup("Running one Explorer query")
            started = utc_now_iso()

            def _emit_single_trace(trace):
                emit_progress(
                    {
                        "thread_event": build_thread_event(
                            "Thread 1",
                            "running",
                            window_start=start,
                            window_end=end,
                            started_at=started,
                            detail="Fetching Explorer window",
                            http_status=trace.get("http_status") or "",
                            phase=trace.get("phase") or "",
                        )
                    }
                )

            last_trace, on_http, on_phase = _query_trace_tracker(_emit_single_trace)
            last_trace["phase"] = "requested"
            _emit_single_trace(last_trace)
            try:
                with use_http_status_callback(on_http, on_phase=on_phase):
                    flows = run_traffic_query(
                        config,
                        session_login_username,
                        login_session_token,
                        payload,
                        timeouts,
                        cancel_check=cancel_check,
                        on_job=on_job,
                    )
            except TrafficQueryKilled:
                emit_progress(
                    {
                        "thread_event": build_thread_event(
                            "Thread 1",
                            "killed",
                            window_start=start,
                            window_end=end,
                            started_at=started,
                            detail="Query killed",
                            http_status=last_trace["http_status"],
                            phase=last_trace["phase"],
                        )
                    }
                )
                if start is None or end is None or end <= start:
                    raise ValueError(
                        "Traffic query was killed and has no time window to split."
                    )
                whole = (end - start).total_seconds()
                half = smaller_window_seconds(whole, floor)
                if half is None:
                    raise ValueError(
                        "Traffic query was killed on a {} window and cannot be "
                        "halved below {}.".format(
                            _format_window_span(whole),
                            _format_window_span(floor),
                        )
                    )
                log(
                    "Query status killed on a {} window. Later windows stay at {}.".format(
                        _format_window_span(whole),
                        _format_window_span(half),
                    )
                )
                raw_flows, windows_run, truncated_unsplittable = query_window(
                    config,
                    session_login_username,
                    login_session_token,
                    payload,
                    start,
                    end,
                    max_results,
                    timeouts,
                    cancel_check=cancel_check,
                    on_job=on_job,
                    progress_callback=emit_progress,
                    initial_span_seconds=half,
                    parallel=parallel,
                    window_save_dir=save_dir,
                    min_window_seconds=floor,
                    stream_state=stream_state,
                )
                if raw_flows is None:
                    raise ValueError("Traffic query failed")
                flows, duplicates = _merged(raw_flows)
            else:
                if flows is None:
                    raise ValueError("Traffic query failed")
                emit_progress(
                    {
                        "thread_event": build_thread_event(
                            "Thread 1",
                            "completed",
                            window_start=start,
                            window_end=end,
                            started_at=started,
                            rows=len(flows),
                            detail="Window complete",
                            http_status=last_trace["http_status"],
                            phase=last_trace["phase"] or "download_completed",
                        )
                    }
                )
                if stream_state is None:
                    save_window_flows(save_dir, 1, start, end, flows)
                windows_run, truncated_unsplittable, duplicates = 1, 0, 0
                if stream_state is not None:
                    fresh = _stream_window(stream_state, flows)
                    emit_progress(
                        {
                            "flow_count": int(stream_state.get("count") or 0),
                            "windows_run": 1,
                            "window_flows": fresh,
                        }
                    )
                    flows = []
                    duplicates = int(stream_state.get("duplicates") or 0)
        else:
            if end <= start:
                raise SystemExit("end_date must be after start_date")
            if long_query:
                _note(
                    "Dynamic query mode: first window {}. Maximum window {}. "
                    "Aim {:.0f}% of {}. Overall range {} .. {}.".format(
                        _format_window_span(PROBE_SECONDS),
                        _format_window_span(initial_span),
                        TARGET_FILL_RATIO * 100.0,
                        max_results,
                        format_payload_when(start),
                        format_payload_when(end),
                    )
                )
            else:
                _note(
                    "Dynamic query mode: first window {}. Aim {:.0f}% of {}. Overall range {} .. {}.".format(
                        _format_window_span(PROBE_SECONDS),
                        TARGET_FILL_RATIO * 100.0,
                        max_results,
                        format_payload_when(start),
                        format_payload_when(end),
                    )
                )
            _finish_setup()
            raw_flows, windows_run, truncated_unsplittable = query_window(
                config,
                session_login_username,
                login_session_token,
                payload,
                start,
                end,
                max_results,
                timeouts,
                cancel_check=cancel_check,
                on_job=on_job,
                progress_callback=emit_progress,
                initial_span_seconds=initial_span,
                parallel=parallel,
                window_save_dir=save_dir,
                min_window_seconds=floor,
                stream_state=stream_state,
            )
            if raw_flows is None:
                raise ValueError("Traffic query failed")
            flows, duplicates = _merged(raw_flows)
    except TrafficQueryCancelled as exc:
        partial = exc.partial or {}
        raw = partial.get("flows") or []
        windows_run = int(partial.get("windows_run") or 0)
        truncated_unsplittable = int(partial.get("truncated_unsplittable") or 0)
        if partial.get("payload") is not None and "dimension_map" in partial:
            # Already a finalized execute result.
            _clear_stream_state(stream_state)
            raise
        if stream_state is not None:
            flows, duplicates = [], int(stream_state.get("duplicates") or 0)
        else:
            flows, duplicates = merge_flow_chunks(raw) if raw else ([], 0)
        return _done(
            flows, windows_run, truncated_unsplittable, duplicates, cancelled=True
        )

    if flows is None:
        raise ValueError("Traffic query failed")

    return _done(flows, windows_run, truncated_unsplittable, duplicates)


def flows_to_ui_table(result):
    """Turn ``execute_traffic_query`` output into Explorer-CSV columns + rows."""
    flows = result.get("flows") or []
    streamed = bool(result.get("streamed"))
    label_cols = label_columns(
        flows, result.get("dimension_map") or {}, result.get("extra_label_keys")
    )
    headers = ui_headers(label_cols)
    iplist_index = result.get("iplist_index")
    rows = []
    if not streamed:
        for flow in flows:
            mapped = flow_to_ui_row(flow, label_cols, iplist_index)
            rows.append([mapped.get(header, "") for header in headers])
    warning = None
    truncated = int(result.get("truncated_unsplittable") or 0)
    max_results = result.get("max_results")
    if truncated:
        warning = (
            "{} window(s) still hit the {}-flow cap and could not be split "
            "further.".format(truncated, max_results)
        )
    payload = result.get("payload") or {}
    extra_keys = result.get("extra_label_keys") or []
    return {
        "columns": headers,
        "rows": rows,
        "flows": flows,
        "dimension_map": dict(result.get("dimension_map") or {}),
        "extra_label_keys": list(extra_keys),
        "flow_count": int(result.get("flow_count") or 0) if streamed else len(flows),
        "windows_run": result.get("windows_run") or 0,
        "streamed": streamed,
        "duplicates": result.get("duplicates") or 0,
        "truncated_unsplittable": truncated,
        "start_date": payload.get("start_date"),
        "end_date": payload.get("end_date"),
        "query_name": payload.get("query_name"),
        "warning": warning,
        "cancelled": bool(result.get("cancelled")),
    }


def collect_traffic_ui(
    args, cancel_check=None, on_job=None, progress_callback=None
):
    """Web-friendly wrapper: UI table or ``ValueError`` (no ``SystemExit``)."""
    try:
        result = execute_traffic_query(
            args,
            cancel_check=cancel_check,
            on_job=on_job,
            progress_callback=progress_callback,
        )
    except TrafficQueryCancelled as exc:
        partial = exc.partial
        if not partial:
            table = {
                "columns": [],
                "rows": [],
                "flow_count": 0,
                "windows_run": 0,
                "duplicates": 0,
                "truncated_unsplittable": 0,
                "start_date": None,
                "end_date": None,
                "query_name": None,
                "warning": None,
                "cancelled": True,
            }
            return table
        table = flows_to_ui_table(partial)
        table["cancelled"] = True
        return table
    except SystemExit as exc:
        code = exc.code
        if isinstance(code, str) and code:
            raise ValueError(code)
        raise ValueError("Traffic query failed")
    return flows_to_ui_table(result)


def run_traffic_report(args):
    attempts = getattr(args, "api_calls_attempts", None)
    if attempts is None:
        attempts = DEFAULT_API_CALL_ATTEMPTS
    progress = RunProgress(["query", "write json", "write csv"])
    try:
        with use_http_retry_attempts(attempts):
            log("API call attempts: {}.".format(attempts))
            result = execute_traffic_query(args)
    except ValueError as exc:
        log(str(exc))
        return 1
    progress.complete("query")

    flows = result["flows"]
    stem = result_file_stem(
        result["config"]["traffic_query_filename"],
        getattr(args, "result_prefix", "") or "",
    )
    json_path = run_unique_path(JSON_DIR, stem, ".json")
    csv_path = run_unique_path(CSV_DIR, stem, ".csv")

    with open(json_path, "w") as handle:
        json.dump(flows, handle)
    log("Combined JSON written to {}".format(json_path))
    progress.complete("write json")

    write_ui_csv(
        flows,
        csv_path,
        result["dimension_map"],
        result["extra_label_keys"],
        result["iplist_index"],
    )
    log("Combined CSV written to {}".format(csv_path))
    progress.complete("write csv")
    log(
        "Windows queried: {}; flows: {}; duplicates dropped: {}".format(
            result["windows_run"], len(flows), result["duplicates"]
        )
    )
    if result["truncated_unsplittable"]:
        log(
            "WARNING: {} window(s) still hit the {}-flow cap and could not "
            "be split further.".format(
                result["truncated_unsplittable"], result["max_results"]
            )
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
