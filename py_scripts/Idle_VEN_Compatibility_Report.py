"""Idle VEN Compatibility Report (workloader-compatible CSV).

Mirrors the CSV shape produced by workloader's ``compatibility`` command:
https://github.com/brian1917/workloader/blob/master/cmd/compatibility/compatibility.go

Flow:
  1. Pull managed workloads (async), or reuse a previous download with
     ``--reuse-workloads``.
  2. Keep workloads with ``enforcement_mode == idle``. When ``--include-list``
     names a host that is present in any other mode, that host is skipped
     and written to ``csv/idle_ven_not_idle_*.csv`` with the mode it is
     actually in. Compatibility still runs for the idle hosts.
  3. Optional filters (all combinable, applied before any report GET):
       * ``--created-after DD-MM-YYYY`` -- workload ``created_at`` on or after
         that UTC date.
       * ``--created-before DD-MM-YYYY`` -- workload ``created_at`` on or before
         that UTC date. Combined with ``--created-after`` this is an inclusive
         period (e.g. 01-07-2026 .. 31-07-2026).
       * ``--include-list FILE`` -- keep a workload when the row href matches
         and the row hostname matches the full hostname, the full name, or
         the short hostname or short name. Other idle VENs are skipped.
       * ``--exclude-list FILE`` -- skip workloads that match this CSV with
         that same hostname-and-href check.
       * ``--previous-report FILE`` -- skip workloads that match a previous
         compatibility CSV with that same hostname-and-href check.
        * ``--reuse-workloads [FILE]`` -- skip the async managed-workloads GET
         and load a previously saved JSON (with no FILE: the most recent
         json/idle_managed_workloads_*.json). Compatibility GETs still run.
       * ``--sync-timeout SECONDS`` -- max idle time per sync GET (default 60).
       * ``--async-timeout SECONDS`` -- max idle time for the async workloads
         initiation (default 1200). ``0`` disables. Timeouts are retried.
       * ``--download-timeout SECONDS`` -- max idle time for the async
         workloads download (default 600). ``0`` disables.
       * ``--non-green-generate-ven-support-bundle`` -- POST a VEN support
         report for yellow and red compatibility status (default: off).
       * ``--max-memory SIZE`` -- soft cap. Default ``2G``. ``0`` disables
         the cap. At the cap, buffered rows and raw reports are written to
         disk and dropped from memory, and the run continues until every
         selected VEN is finished.
  4. For each remaining VEN, GET ``/orgs/<org>/vens/<ven-id>/compatibility_report``
     (``--workers`` / ``--agents`` parallel workers, default 4; 0.2s pacing
     per worker; auto-retry on HTTP 429 / connection reset).
  5. Map qualify_tests into the fixed workloader columns (mostly *status*
     colours: green / yellow / red / na -- not the raw values). Each row
     also lists the workload interfaces and IPs. When any check whose name
     starts with ipv4 or ipv6 is not green, or when iptables_rule_cnt or
     ip6tables_rule_cnt is not green, the row includes the process
     details and open ports. Those ports are not in the async workload
     download (``services`` is empty there); they are read from
     ``services.open_service_ports`` on a single-workload GET. The last
     columns are the PCE workload URL and empty Conclusion and Findings
     cells for the reviewer.
  6. Keep every processed idle VEN in the CSV. Empty reports / missing
     qualify_status / no ven.href are warnings; GET/parse failures are
     errors. A trailing ``detail`` column holds the message (blank for
     green/ok). The end-of-run summary counts Warning vs Error workloads.
  7. Optional: when ``--non-green-generate-ven-support-bundle`` is set and
     ``qualify_status`` is yellow or red, POST a VEN support-report request.
  8. Checkpoint the compatibility CSV + JSON every 100 rows (and at end),
     including warning and error rows. Compatibility CSV and the yellow-VEN
     support-request list use dated filenames so runs do not overwrite
     each other.

Usage::

    python py_scripts/Idle_VEN_Compatibility_Report.py
    python py_scripts/Idle_VEN_Compatibility_Report.py --limit 300   # test
    python py_scripts/Idle_VEN_Compatibility_Report.py --created-after 01-07-2026
    python py_scripts/Idle_VEN_Compatibility_Report.py --created-before 31-07-2026
    python py_scripts/Idle_VEN_Compatibility_Report.py --created-after 01-07-2026 --created-before 31-07-2026
    python py_scripts/Idle_VEN_Compatibility_Report.py --include-list include.csv
    python py_scripts/Idle_VEN_Compatibility_Report.py --exclude-list exclude.csv
    python py_scripts/Idle_VEN_Compatibility_Report.py --previous-report previous.csv
    python py_scripts/Idle_VEN_Compatibility_Report.py --reuse-workloads
    python py_scripts/Idle_VEN_Compatibility_Report.py --reuse-workloads path/to/managed_workloads.json
    python py_scripts/Idle_VEN_Compatibility_Report.py --sync-timeout 120 --async-timeout 1800 --download-timeout 1200
    python py_scripts/Idle_VEN_Compatibility_Report.py --workers 8
    python py_scripts/Idle_VEN_Compatibility_Report.py --max-memory 2G
    python py_scripts/Idle_VEN_Compatibility_Report.py --non-green-generate-ven-support-bundle
    python py_scripts/Idle_VEN_Compatibility_Report.py --cleanup-temp

    ./execute/Idle_VEN_Compatibility_Report/Idle_VEN_Compatibility_Report.sh
    execute\\Idle_VEN_Compatibility_Report\\Idle_VEN_Compatibility_Report.bat

Output::

    results/Idle_VEN_Compatibility_Report/
      csv/idle_ven_compatibility_report_YYYYMMDD_HHMMSS_<pid>.csv  (final)
      csv/idle_ven_not_idle_YYYYMMDD_HHMMSS_<pid>.csv              (when needed)
      csv/ven_support_report_requests_YYYYMMDD_HHMMSS_<pid>.csv    (final)
      json/idle_managed_workloads_YYYYMMDD_HHMMSS_<pid>.json  (intermediate)
      json/compatibility_reports_YYYYMMDD_HHMMSS_<pid>.json        (final)

Every filename carries the run's timestamp + pid so several operators can run
this report at the same time without reading or overwriting each other's
data. Each JSON name keeps only the two newest copies automatically; CSV
files are not trimmed. ``--cleanup-temp`` removes only the intermediate
managed-workloads JSON this run downloaded; the raw compatibility_reports
JSON is kept because it is part of the report bundle.
"""

import argparse
import csv
import ctypes
import gc
import json
import os
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone

import urllib3

sys.path.insert(
    0,
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
)

from core_py.run_progress import RunProgress
from core_py.workload_list import (
    load_hostname_href_rows,
    workload_matches_hostname_and_href,
)
from core_py.functions import (
    add_cleanup_arguments,
    add_timeout_arguments,
    authenticate_and_get_tokens,
    cleanup_tracked_temp_files,
    find_latest_collection,
    print_last_collection,
    publish_shared_json,
    getAPI,
    getManagedWorkloadsASyncAPI,
    getVenCompatibilityReport,
    get_credentials_and_config,
    get_results_dir,
    parse_async_collection,
    requestVenSupportReport,
    run_unique_path,
    track_temp_file,
)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

RESULTS_DIR = get_results_dir(__file__)
CSV_DIR = os.path.join(RESULTS_DIR, "csv")
JSON_DIR = os.path.join(RESULTS_DIR, "json")
os.makedirs(CSV_DIR, exist_ok=True)
os.makedirs(JSON_DIR, exist_ok=True)

WORKLOADS_BASENAME = "idle_managed_workloads.json"
# Named per run in main() (``<basename>_<stamp>_<pid>``) so concurrent
# operators never read or overwrite each other's files.
REPORTS_JSON = None
CSV_PATH = None
SUPPORT_CSV_PATH = None

IDLE_MODE = "idle"
NOT_IDLE_COLUMNS = ["hostname", "href", "enforcement_mode"]
GREEN_STATUS = "green"
SUPPORT_BUNDLE_STATUSES = frozenset({"yellow", "red"})
CREATED_AFTER_FMT = "%d-%m-%Y"
DETAIL_COLUMN = "detail"
INTERFACE_COLUMN = "interfaces"
PROCESS_COLUMN = "process_details"
OPEN_PORTS_COLUMN = "open_ports"
PCE_URL_COLUMN = "pce_url"
CONCLUSION_COLUMN = "Conclusion"
FINDINGS_COLUMN = "Findings"
_PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp"}
ISSUE_KIND_KEY = "_issue_kind"

# CSV ``status`` / issue-kind values that count as warning or error.
# Fetch failures use status ``error``; empty/missing reports use ``warning``.
WARNING_STATUSES = frozenset({"yellow", "warning"})
ERROR_STATUSES = frozenset({"red", "error"})
WARNING_ISSUE_KINDS = frozenset(
    {"empty_report", "no_results", "no_qualify_status", "no_ven"}
)
ERROR_ISSUE_KINDS = frozenset({"fetch_error", "http_error", "parse_error"})

# Pace compatibility_report GETs and checkpoint progress so a long run can
# survive rate-limits / interruption without losing all work.
API_CALL_DELAY_SEC = 0.2
SAVE_EVERY_N_ROWS = 100
DEFAULT_WORKERS = 4

_print_lock = threading.Lock()


def emit(message):
    """Print from any thread without interleaving lines."""
    with _print_lock:
        print(message, flush=True)


def positive_int(value):
    try:
        parsed = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "invalid value {!r}; expected a positive integer".format(value)
        )
    if parsed < 1:
        raise argparse.ArgumentTypeError("value must be >= 1")
    return parsed


_MEMORY_LIMIT_RE = re.compile(
    r"^\s*(\d+(?:\.\d+)?)\s*([kmgt]?b?)?\s*$", re.IGNORECASE
)
DEFAULT_MAX_MEMORY = 2 * 1024 ** 3

_MEMORY_UNITS = {
    "": 1024 ** 2,
    "b": 1,
    "k": 1024,
    "kb": 1024,
    "m": 1024 ** 2,
    "mb": 1024 ** 2,
    "g": 1024 ** 3,
    "gb": 1024 ** 3,
    "t": 1024 ** 4,
    "tb": 1024 ** 4,
}


def parse_memory_limit(value):
    """Return a byte cap. ``0`` disables the cap.

    A bare number is megabytes. Suffixes ``K``, ``M``, ``G``, and ``T``
    (optional ``B``) are accepted, for example ``512M`` or ``2G``.
    """
    text = ("" if value is None else str(value)).strip()
    match = _MEMORY_LIMIT_RE.match(text)
    if not match:
        raise argparse.ArgumentTypeError(
            "invalid memory limit {!r}; expected 0, megabytes, or a size "
            "such as 512M or 2G".format(value)
        )
    amount = float(match.group(1))
    unit = (match.group(2) or "").lower()
    if amount < 0:
        raise argparse.ArgumentTypeError("memory limit must be >= 0")
    if amount == 0:
        return 0
    return int(amount * _MEMORY_UNITS[unit])


def format_bytes(num):
    """Short size for logs, using 1024-based units."""
    value = float(num or 0)
    for unit in ("B", "K", "M", "G", "T"):
        if value < 1024 or unit == "T":
            if unit == "B":
                return "{}B".format(int(value))
            return "{:.1f}{}".format(value, unit)
        value /= 1024.0
    return "{:.1f}T".format(value)


def process_rss_bytes():
    """Current resident memory of this process, in bytes.

    ``ru_maxrss`` is a high-water mark and does not drop after data is
    freed, so it cannot drive a cap that keeps the run going. Linux reads
    ``VmRSS``. macOS reads the live resident size from ``task_info``.
    """
    try:
        with open("/proc/self/status", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    if sys.platform == "darwin":
        rss = _darwin_rss_bytes()
        if rss is not None:
            return rss
    try:
        import subprocess

        raw = subprocess.check_output(
            ["ps", "-o", "rss=", "-p", str(os.getpid())],
            stderr=subprocess.DEVNULL,
            text=True,
        )
        return int(raw.strip() or "0") * 1024
    except (OSError, ValueError, subprocess.SubprocessError):
        return 0


def _darwin_rss_bytes():
    """Live resident size via ``task_info(MACH_TASK_BASIC_INFO)``."""
    try:
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    except OSError:
        return None

    class TimeVal(ctypes.Structure):
        _fields_ = [
            ("seconds", ctypes.c_int32),
            ("microseconds", ctypes.c_int32),
        ]

    class MachTaskBasicInfo(ctypes.Structure):
        _fields_ = [
            ("virtual_size", ctypes.c_uint64),
            ("resident_size", ctypes.c_uint64),
            ("resident_size_max", ctypes.c_uint64),
            ("user_time", TimeVal),
            ("system_time", TimeVal),
            ("policy", ctypes.c_int32),
            ("suspend_count", ctypes.c_int32),
        ]

    count = ctypes.c_uint32(
        ctypes.sizeof(MachTaskBasicInfo) // ctypes.sizeof(ctypes.c_int)
    )
    info = MachTaskBasicInfo()
    libc.mach_task_self.restype = ctypes.c_uint32
    libc.task_info.argtypes = [
        ctypes.c_uint32,
        ctypes.c_int32,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    libc.task_info.restype = ctypes.c_int32
    status = libc.task_info(
        libc.mach_task_self(),
        20,  # MACH_TASK_BASIC_INFO
        ctypes.byref(info),
        ctypes.byref(count),
    )
    if status != 0:
        return None
    return int(info.resident_size)

# Core Illumio label types stay as stable CSV columns (blank when absent).
# Any other label keys are discovered from the idle workloads being reported.
CORE_LABEL_COLUMNS = ("app", "env", "loc", "role")

CHECK_COLUMNS = [
    "required_packages_installed",
    "required_packages_missing",
    "ipsec_service_enabled",
    "ipv4_forwarding_enabled",
    "ipv4_forwarding_pkt_cnt",
    "iptables_rule_cnt",
    "ipv6_global_scope",
    "ipv6_active_conn_cnt",
    "ip6tables_rule_cnt",
    "routing_table_conflict",
    "IPv6_enabled",
    "Unwanted_nics",
    "GroupPolicy",
]

# Map API qualify_tests keys (any casing variant) -> CHECK_COLUMNS name.
# When the key is present on a test object, that test's ``status`` is written
# into the mapped column (workloader behaviour).
STATUS_KEY_ALIASES = {
    "required_packages_installed": "required_packages_installed",
    "ipsec_service_enabled": "ipsec_service_enabled",
    "ipv4_forwarding_enabled": "ipv4_forwarding_enabled",
    "ipv4_forwarding_pkt_cnt": "ipv4_forwarding_pkt_cnt",
    "iptables_rule_cnt": "iptables_rule_cnt",
    "ipv6_global_scope": "ipv6_global_scope",
    "ipv6_active_conn_cnt": "ipv6_active_conn_cnt",
    "ip6tables_rule_cnt": "ip6tables_rule_cnt",
    "routing_table_conflict": "routing_table_conflict",
    "ipv6_enabled": "IPv6_enabled",
    "ipv6enabled": "IPv6_enabled",
    "unwanted_nics": "Unwanted_nics",
    "unwantednics": "Unwanted_nics",
    "group_policy": "GroupPolicy",
    "grouppolicy": "GroupPolicy",
}


def classify_warning_vs_error(status, issue_kind=None):
    """Return ``warning``, ``error``, or ``None`` for one workload row.

    Each workload is counted once. Error wins if both would apply.

    * ``yellow`` qualify_status (or status ``warning``) -> warning
    * ``red`` qualify_status (or status ``error``) -> error
    * empty/missing report, missing ven.href (``issue_kind``) -> warning
    * GET/parse/HTTP failure (``issue_kind`` fetch_error) -> error
    * ``green`` / ``na`` with no issue -> neither
    """
    kind = (issue_kind or "").strip().lower()
    value = (status or "").strip().lower()
    if kind in ERROR_ISSUE_KINDS or value in ERROR_STATUSES:
        return "error"
    if kind in WARNING_ISSUE_KINDS or value in WARNING_STATUSES:
        return "warning"
    return None


def row_host_identity(row):
    """Label + href for Filter summary listing (CSV process order).

    Prefer hostname; fall back to name, then href, so the line is still
    useful when hostname is empty.
    """
    href = (row.get("href") or "").strip()
    hostname = (row.get("hostname") or "").strip()
    name = (row.get("name") or "").strip()
    label = hostname or name or href or "(unknown)"
    return (label, href)


def empty_outcome_tallies():
    """Counters for the end-of-run summary. Updated per row so a memory
    flush can drop the row itself and still finish the summary.
    """
    return {
        "warning": 0,
        "error": 0,
        "green": 0,
        "na": 0,
        "yellow": 0,
        "red": 0,
        "empty_or_missing_report": 0,
        "fetch_error": 0,
        "warning_hosts": [],
        "error_hosts": [],
    }


def note_row_outcome(tallies, row):
    """Fold one CSV row into ``tallies`` (same rules as the final summary)."""
    status = (row.get("status") or "").strip().lower()
    kind = row.get(ISSUE_KIND_KEY)
    severity = classify_warning_vs_error(status, kind)
    if severity == "error":
        tallies["error"] += 1
        tallies["error_hosts"].append(row_host_identity(row))
    elif severity == "warning":
        tallies["warning"] += 1
        tallies["warning_hosts"].append(row_host_identity(row))
    if status == "green":
        tallies["green"] += 1
    elif status == "na":
        tallies["na"] += 1
    elif status == "yellow":
        tallies["yellow"] += 1
    elif status == "red":
        tallies["red"] += 1
    if kind in WARNING_ISSUE_KINDS:
        tallies["empty_or_missing_report"] += 1
    elif kind in ERROR_ISSUE_KINDS:
        tallies["fetch_error"] += 1


def tally_row_outcomes(rows):
    """Count warning/error buckets and collect host identities.

    Hosts are recorded in the same loop as the counts, in process/CSV
    order. Error wins, so a workload is never listed under both.
    """
    tallies = empty_outcome_tallies()
    for row in rows:
        note_row_outcome(tallies, row)
    return tallies


def extract_ven_href(workload):
    ven = workload.get("ven")
    if isinstance(ven, dict):
        href = ven.get("href")
        if href:
            return href
    return None


def fetch_compatibility_report(
    workload, session_user, session_token, config, timeout
):
    """GET one VEN compatibility report. Runs on a worker thread."""
    hostname = workload.get("hostname", "") or ""
    workload_href = workload.get("href", "") or ""
    ven_href = extract_ven_href(workload)
    if not ven_href:
        return {
            "workload": workload,
            "hostname": hostname,
            "workload_href": workload_href,
            "ven_href": None,
            "report": None,
            "error": None,
            "skipped": "no_ven",
        }
    try:
        report = getVenCompatibilityReport(
            session_user,
            session_token,
            config["pce_fqdn"],
            config["pce_port"],
            config["api_version"],
            ven_href,
            config["ssl_verify"],
            request_delay=API_CALL_DELAY_SEC,
            timeout=timeout,
        )
        return {
            "workload": workload,
            "hostname": hostname,
            "workload_href": workload_href,
            "ven_href": ven_href,
            "report": report,
            "error": None,
            "skipped": None,
        }
    except Exception as exc:
        return {
            "workload": workload,
            "hostname": hostname,
            "workload_href": workload_href,
            "ven_href": ven_href,
            "report": None,
            "error": str(exc),
            "skipped": None,
        }


def label_map(workload):
    """Return {label_key: value} from a workload's labels list."""
    out = {}
    for label in workload.get("labels") or []:
        if not isinstance(label, dict):
            continue
        key = label.get("key")
        if key:
            out[key] = label.get("value", "") or ""
    return out


def discover_label_columns(workloads):
    """Return stable core keys first, then other keys found on workloads.

    ``app``/``env``/``loc``/``role`` always appear (blank when absent). Extra
    types are taken only from workload ``labels`` keys present in the
    filtered idle set — never from a frozen org-specific list.
    """
    extras = set()
    for workload in workloads or []:
        for key in label_map(workload):
            if key not in CORE_LABEL_COLUMNS:
                extras.add(key)
    return list(CORE_LABEL_COLUMNS) + sorted(extras)


def build_csv_columns(label_columns):
    """Full header row: fixed workloader fields with dynamic label columns."""
    return (
        ["hostname", "href", "status"]
        + list(label_columns)
        + ["os_id", "os_details"]
        + CHECK_COLUMNS
        + [INTERFACE_COLUMN, PROCESS_COLUMN, OPEN_PORTS_COLUMN]
        + ["raw_data", DETAIL_COLUMN]
        + [PCE_URL_COLUMN, CONCLUSION_COLUMN, FINDINGS_COLUMN]
    )


def interface_strings(workload):
    """Same interface cell as Workload Export: ``name:address/prefix``."""
    parts = []
    for iface in (workload or {}).get("interfaces") or []:
        if not isinstance(iface, dict):
            continue
        name = iface.get("name") or ""
        address = iface.get("address") or ""
        cidr = iface.get("cidr_block")
        if cidr:
            parts.append("{}:{}/{}".format(name, address, cidr))
        else:
            parts.append("{}:{}".format(name, address))
    return ";".join(parts)


def pce_workload_url(href, pce_fqdn, pce_port):
    """Browser link to the workload details page on this PCE."""
    workload_id = (href or "").rstrip("/").split("/")[-1]
    base = (pce_fqdn or "").strip().rstrip("/")
    if not workload_id or not base:
        return ""
    port = "" if pce_port is None else str(pce_port).strip()
    host = base.split("://", 1)[-1]
    if port and ":" not in host:
        base = "{}:{}".format(base, port)
    return "{}/#/workloads/{}".format(base, workload_id)


def _is_non_green(status):
    value = (status or "").strip().lower()
    return bool(value) and value not in ("green", "na")


_RULE_COUNT_KEYS = frozenset(("iptables_rule_cnt", "ip6tables_rule_cnt"))


def _is_ipv4_or_ipv6_key(key):
    """True for ipv4*, ipv6*, and the IPv4 / IPv6 iptables rule counts."""
    norm = _normalize_key(key)
    return (
        norm.startswith("ipv4")
        or norm.startswith("ipv6")
        or norm in _RULE_COUNT_KEYS
    )


def status_needs_port_detail(status):
    """True for yellow, red, error, and warning. Green and na stay blank.

    Column C uses ``red`` for an error qualify status and ``warning`` or
    ``error`` when the compatibility report itself could not be read.
    """
    return _is_non_green(status)


def workload_has_open_ports(workload):
    """True when this workload object already carries listening-port records."""
    services = (workload or {}).get("services")
    if not isinstance(services, dict):
        return False
    ports = services.get("open_service_ports")
    if ports is None:
        ports = services.get("open_ports")
    return isinstance(ports, list) and bool(ports)


def _append_port_record(records, value):
    if isinstance(value, list):
        for item in value:
            _append_port_record(records, item)
        return
    if not isinstance(value, dict):
        return
    if any(
        key in value
        for key in (
            "process_name",
            "process",
            "process_path",
            "path",
            "port",
            "port_number",
            "protocol",
            "win_service_name",
        )
    ):
        records.append(value)
        return
    for item in value.values():
        _append_port_record(records, item)


def listening_records(workload, report):
    """Open-port records from the workload service report and the compatibility report."""
    records = []
    services = (workload or {}).get("services")
    if isinstance(services, dict):
        _append_port_record(
            records,
            services.get("open_service_ports") or services.get("open_ports"),
        )
    results = (report or {}).get("results") or {}
    if isinstance(results, dict):
        for key in ("open_service_ports", "open_ports", "processes"):
            _append_port_record(records, results.get(key))
        tests = results.get("qualify_tests") or []
        if isinstance(tests, list):
            for test in tests:
                if not isinstance(test, dict):
                    continue
                for key, value in test.items():
                    if key != "status" and _is_ipv4_or_ipv6_key(key):
                        _append_port_record(records, value)
    return records


def _proto_name(value):
    try:
        number = int(value)
    except (TypeError, ValueError):
        return "" if value is None else str(value).strip()
    return _PROTO_NAMES.get(number, str(number))


def format_process_details(records):
    """One entry per distinct process, user, package, and path."""
    lines = []
    seen = set()
    for item in records or []:
        if not isinstance(item, dict):
            continue
        process = str(item.get("process_name") or item.get("process") or "").strip()
        path = str(item.get("process_path") or item.get("path") or "").strip()
        user = str(item.get("user") or "").strip()
        package = str(item.get("package") or "").strip()
        win = str(item.get("win_service_name") or "").strip()
        if not any((process, path, user, package, win)):
            continue
        key = (process.lower(), path.lower(), user.lower(), package.lower(), win.lower())
        if key in seen:
            continue
        seen.add(key)
        bits = [part for part in (process, path) if part]
        if user:
            bits.append("user={}".format(user))
        if package:
            bits.append("package={}".format(package))
        if win:
            bits.append("service={}".format(win))
        lines.append(" ".join(bits))
    return "; ".join(lines)


def format_open_ports(records):
    """One entry per listening port: process, protocol/port, address, user."""
    lines = []
    for item in records or []:
        if not isinstance(item, dict):
            continue
        process = str(item.get("process_name") or item.get("process") or "").strip()
        proto = _proto_name(item.get("protocol"))
        port = item.get("port")
        if port is None:
            port = item.get("port_number")
        port_text = "" if port is None else str(port).strip()
        address = str(item.get("address") or "").strip()
        user = str(item.get("user") or "").strip()
        package = str(item.get("package") or "").strip()
        win = str(item.get("win_service_name") or "").strip()
        bits = []
        if process:
            bits.append(process)
        if proto or port_text:
            bits.append("{}/{}".format(proto, port_text).strip("/"))
        if address:
            bits.append(address)
        if user:
            bits.append("user={}".format(user))
        if package:
            bits.append("package={}".format(package))
        if win:
            bits.append("service={}".format(win))
        if bits:
            lines.append(" ".join(bits))
    return "; ".join(lines)


def default_check_values(os_id):
    """OS-based defaults matching workloader compatibility.go."""
    values = {
        "required_packages_installed": "green",
        "required_packages_missing": "",
        "ipsec_service_enabled": "green",
        "IPv6_enabled": "na",
        "Unwanted_nics": "na",
        "GroupPolicy": "na",
        "ipv4_forwarding_enabled": "green",
        "ipv4_forwarding_pkt_cnt": "green",
        "iptables_rule_cnt": "green",
        "ipv6_global_scope": "green",
        "ipv6_active_conn_cnt": "green",
        "ip6tables_rule_cnt": "green",
        "routing_table_conflict": "green",
    }
    if "win" in (os_id or "").lower():
        values["IPv6_enabled"] = "green"
        values["Unwanted_nics"] = "green"
        values["GroupPolicy"] = "green"
        values["ipv4_forwarding_enabled"] = "na"
        values["ipv4_forwarding_pkt_cnt"] = "na"
        values["iptables_rule_cnt"] = "na"
        values["ipv6_global_scope"] = "na"
        values["ipv6_active_conn_cnt"] = "na"
        values["ip6tables_rule_cnt"] = "na"
        values["routing_table_conflict"] = "na"
    return values


def _normalize_key(key):
    return (key or "").replace("-", "_").lower()


def apply_qualify_tests(checks, report):
    """Update ``checks`` from report.results.qualify_tests (workloader logic).

    For most fields: if the API object contains that check key, overwrite the
    column with the object's ``status`` colour.

    ``required_packages_missing`` is special -- join the list with ``;``.
    """
    results = report.get("results") or {}
    tests = results.get("qualify_tests") or []
    if not isinstance(tests, list):
        return

    for test in tests:
        if not isinstance(test, dict):
            continue
        status = test.get("status", "")

        for key, value in test.items():
            if key == "status":
                continue
            norm = _normalize_key(key)

            # Missing packages -> joined list (not a status colour).
            if norm == "required_packages_missing":
                if isinstance(value, (list, tuple)):
                    checks["required_packages_missing"] = ";".join(
                        str(v) for v in value if v is not None
                    )
                elif value is not None:
                    checks["required_packages_missing"] = str(value)
                continue

            # required_packages (the full list) is ignored by workloader output.
            if norm == "required_packages":
                continue

            column = STATUS_KEY_ALIASES.get(norm)
            if column and value is not None:
                checks[column] = status if status is not None else ""


def _base_row(
    workload,
    label_columns,
    status="",
    detail="",
    raw_data="",
    checks=None,
    issue_kind=None,
    pce_fqdn="",
    pce_port="",
    process_details="",
    open_ports="",
):
    """One CSV row: workloader columns plus interfaces, URL, and review fields."""
    hostname = workload.get("hostname", "") or ""
    href = workload.get("href", "") or ""
    name = workload.get("name", "") or ""
    os_id = workload.get("os_id", "") or ""
    os_detail = workload.get("os_detail", "") or ""
    labels = label_map(workload)
    row = {
        "hostname": hostname,
        "href": href,
        "name": name,
        "status": status,
        "os_id": os_id,
        "os_details": os_detail,
        "raw_data": raw_data or "",
        DETAIL_COLUMN: detail or "",
        INTERFACE_COLUMN: interface_strings(workload),
        PROCESS_COLUMN: process_details or "",
        OPEN_PORTS_COLUMN: open_ports or "",
        PCE_URL_COLUMN: pce_workload_url(href, pce_fqdn, pce_port),
        CONCLUSION_COLUMN: "",
        FINDINGS_COLUMN: "",
    }
    for key in label_columns:
        row[key] = labels.get(key, "")
    check_values = checks if checks is not None else {}
    for col in CHECK_COLUMNS:
        row[col] = check_values.get(col, "")
    if issue_kind:
        row[ISSUE_KIND_KEY] = issue_kind
    return row


def build_issue_row(
    workload,
    label_columns,
    status,
    detail,
    issue_kind,
    raw_data="",
    pce_fqdn="",
    pce_port="",
    service_loader=None,
    report=None,
):
    """CSV row for a fetch/processing warning or error (checks left blank)."""
    process_details, open_ports = port_detail(
        workload, report, service_loader, status
    )
    return _base_row(
        workload,
        label_columns,
        status=status,
        detail=detail,
        raw_data=raw_data,
        issue_kind=issue_kind,
        pce_fqdn=pce_fqdn,
        pce_port=pce_port,
        process_details=process_details,
        open_ports=open_ports,
    )


def fetch_workload_service_report(
    workload, session_user, session_token, config, timeout
):
    """GET one workload and keep ``services`` and ``interfaces``.

    The async workload collection leaves ``services`` as ``{}``. Process
    name, user, package, and open ports are on the single-workload GET,
    under ``services.open_service_ports``.
    """
    href = (workload.get("href") or "").strip()
    if not href:
        return
    if not href.startswith("/"):
        href = "/" + href
    url = "{}:{}/{}{}".format(
        config["pce_fqdn"],
        config["pce_port"],
        config["api_version"],
        href,
    )
    if API_CALL_DELAY_SEC and API_CALL_DELAY_SEC > 0:
        time.sleep(API_CALL_DELAY_SEC)
    print("GET workload services {}".format(url), flush=True)
    data = getAPI(
        url,
        {
            "Accept": "application/json",
            "Authorization": "{}:{}".format(session_user, session_token),
        },
        session_user,
        session_token,
        config["ssl_verify"],
        timeout=timeout,
    )
    if not isinstance(data, dict):
        return
    services = data.get("services")
    if isinstance(services, dict):
        workload["services"] = services
    interfaces = data.get("interfaces")
    if isinstance(interfaces, list) and interfaces:
        workload["interfaces"] = interfaces


def port_detail(workload, report, service_loader, status):
    """Process names and listening ports for a yellow, error, or warning row."""
    if not status_needs_port_detail(status):
        return "", ""
    if service_loader and not workload_has_open_ports(workload):
        service_loader(workload)
    records = listening_records(workload, report)
    return format_process_details(records), format_open_ports(records)


def build_row(
    workload,
    report,
    label_columns,
    pce_fqdn="",
    pce_port="",
    service_loader=None,
):
    """Build one workloader-style CSV row (always exported).

    Empty/missing reports are included with status ``warning`` and a
    ``detail`` message instead of being dropped from the file.
    """
    hostname = workload.get("hostname", "") or ""
    os_id = workload.get("os_id", "") or ""
    online = "true" if workload.get("online") else "false"

    if not isinstance(report, dict) or not report:
        return build_issue_row(
            workload,
            label_columns,
            status="warning",
            detail=(
                "{} is an idle {} workload but does not have a "
                "compatibility report".format(hostname, online)
            ),
            issue_kind="empty_report",
            pce_fqdn=pce_fqdn,
            pce_port=pce_port,
            service_loader=service_loader,
            report=report,
        )

    raw = json.dumps(report, separators=(",", ":"))
    results = report.get("results")
    qualify_status = report.get("qualify_status", "") or ""
    if not results:
        return build_issue_row(
            workload,
            label_columns,
            status="warning",
            detail=(
                "{} is an idle {} workload but does not have "
                "compatibility results".format(hostname, online)
            ),
            issue_kind="no_results",
            raw_data=raw,
            pce_fqdn=pce_fqdn,
            pce_port=pce_port,
            service_loader=service_loader,
            report=report,
        )
    if not qualify_status:
        checks = default_check_values(os_id)
        apply_qualify_tests(checks, report)
        process_details, open_ports = port_detail(
            workload, report, service_loader, "warning"
        )
        row = _base_row(
            workload,
            label_columns,
            status="warning",
            detail=(
                "{} is an idle {} workload but does not have a "
                "compatibility report".format(hostname, online)
            ),
            raw_data=raw,
            checks=checks,
            issue_kind="no_qualify_status",
            pce_fqdn=pce_fqdn,
            pce_port=pce_port,
            process_details=process_details,
            open_ports=open_ports,
        )
        return row

    checks = default_check_values(os_id)
    apply_qualify_tests(checks, report)
    process_details, open_ports = port_detail(
        workload, report, service_loader, qualify_status
    )
    return _base_row(
        workload,
        label_columns,
        status=qualify_status,
        detail="",
        raw_data=raw,
        checks=checks,
        pce_fqdn=pce_fqdn,
        pce_port=pce_port,
        process_details=process_details,
        open_ports=open_ports,
    )


def write_csv(rows, path, fieldnames):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in fieldnames})


def append_csv(rows, path, fieldnames):
    """Append data rows. The file already has a header."""
    with open(path, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in fieldnames})


def write_support_request_csv(rows, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f, fieldnames=["hostname", "ven_href", "http_code"]
        )
        writer.writeheader()
        for row in rows:
            writer.writerow(
                {
                    "hostname": row.get("hostname", ""),
                    "ven_href": row.get("ven_href", ""),
                    "http_code": row.get("http_code", ""),
                }
            )


def save_checkpoint(rows, raw_reports, fieldnames, reason=""):
    """Persist CSV + raw reports JSON (full rewrite of current progress)."""
    write_csv(rows, CSV_PATH, fieldnames)
    with open(REPORTS_JSON, "w", encoding="utf-8") as f:
        json.dump(raw_reports, f, indent=2)
    suffix = " ({})".format(reason) if reason else ""
    print(
        "    checkpoint: {} row(s) -> {}{}".format(len(rows), CSV_PATH, suffix)
    )


def _write_report_object(handle, reports, first):
    """Write ``reports`` as JSON object members. Return whether any were written."""
    for key, value in reports.items():
        if not first:
            handle.write(",\n")
        first = False
        handle.write(json.dumps(key))
        handle.write(": ")
        json.dump(value, handle)
    return first


def merge_report_spills(spill_paths, dest):
    """Combine spill files into one JSON object without holding them all.

    Each spill is loaded, written, and dropped before the next one is read.
    """
    first = True
    with open(dest, "w", encoding="utf-8") as out:
        out.write("{")
        for path in spill_paths:
            with open(path, encoding="utf-8") as handle:
                chunk = json.load(handle)
            if chunk:
                first = _write_report_object(out, chunk, first)
            del chunk
        if not first:
            out.write("\n")
        out.write("}\n")


class ReportBuffer:
    """CSV rows and raw reports, spilled to disk when memory reaches the cap.

    With no cap, checkpoints rewrite the in-memory progress and the lists
    stay resident until the end. With a cap, crossing it writes what is
    buffered and drops it so the rest of the VENs can still be fetched.
    The run does not stop because of the cap.
    """

    def __init__(self, max_bytes, fieldnames):
        self.max_bytes = max_bytes or 0
        self.fieldnames = fieldnames
        self.rows = []
        self.raw_reports = {}
        self.outcomes = empty_outcome_tallies()
        self.rows_written = 0
        self.spilled = False
        self.spill_paths = []
        self.flush_count = 0
        self._over_warned = False

    def over_limit(self):
        if not self.max_bytes:
            return False
        return process_rss_bytes() >= self.max_bytes

    def add_report(self, ven_href, report):
        if ven_href:
            self.raw_reports[ven_href] = report

    def add_row(self, row):
        self.rows.append(row)
        note_row_outcome(self.outcomes, row)
        total = self.rows_written + len(self.rows)
        if self.over_limit():
            self.flush(
                "memory limit {} (now {})".format(
                    format_bytes(self.max_bytes),
                    format_bytes(process_rss_bytes()),
                )
            )
        elif total and total % SAVE_EVERY_N_ROWS == 0:
            if self.spilled:
                self.flush("batch {}".format(total // SAVE_EVERY_N_ROWS))
            else:
                save_checkpoint(
                    self.rows,
                    self.raw_reports,
                    self.fieldnames,
                    reason="batch {}".format(total // SAVE_EVERY_N_ROWS),
                )

    def flush(self, reason):
        """Write buffered rows and reports, then drop them. Always returns.

        A flush that still leaves the process above the cap logs a warning
        and continues. Fetching the remaining VENs is not aborted.
        """
        try:
            if self.rows:
                if self.spilled:
                    append_csv(self.rows, CSV_PATH, self.fieldnames)
                else:
                    write_csv(self.rows, CSV_PATH, self.fieldnames)
                self.rows_written += len(self.rows)
                self.rows.clear()
                # The CSV on disk is now ahead of memory. Later flushes append.
                self.spilled = True
            if self.raw_reports:
                spill_path = "{}_spill{:04d}.json".format(
                    os.path.splitext(REPORTS_JSON)[0],
                    len(self.spill_paths) + 1,
                )
                with open(spill_path, "w", encoding="utf-8") as handle:
                    json.dump(self.raw_reports, handle)
                self.spill_paths.append(spill_path)
                track_temp_file(spill_path)
                self.raw_reports.clear()
            self.spilled = True
            self.flush_count += 1
            gc.collect()
            rss = process_rss_bytes()
            print(
                "    memory flush ({}): {} row(s) on disk, RSS {} / limit {} "
                "-- continuing".format(
                    reason,
                    self.rows_written,
                    format_bytes(rss),
                    format_bytes(self.max_bytes) if self.max_bytes else "none",
                )
            )
            if self.max_bytes and rss >= self.max_bytes and not self._over_warned:
                self._over_warned = True
                print(
                    "    WARN: RSS still at or above the memory limit after "
                    "flush; the run continues and will finish the remaining VENs"
                )
        except Exception as exc:
            print(
                "    WARN: memory flush failed ({}) -- continuing with "
                "data kept in memory".format(exc)
            )

    def finish(self):
        """Write whatever is still buffered and close the reports JSON."""
        if not self.spilled:
            save_checkpoint(
                self.rows, self.raw_reports, self.fieldnames, reason="final"
            )
            return
        if self.rows or self.raw_reports:
            self.flush("final")
        merge_report_spills(self.spill_paths, REPORTS_JSON)
        for path in self.spill_paths:
            try:
                os.remove(path)
            except OSError:
                pass
        self.spill_paths = []


def parse_created_date(value):
    """Parse ``DD-MM-YYYY`` into midnight UTC. Used as argparse type."""
    try:
        day = datetime.strptime(value, CREATED_AFTER_FMT).date()
    except ValueError:
        raise argparse.ArgumentTypeError(
            "invalid date {!r}; expected DD-MM-YYYY (e.g. 17-08-2026)".format(
                value
            )
        )
    return datetime(day.year, day.month, day.day, tzinfo=timezone.utc)


def existing_csv_path(value):
    if not os.path.isfile(value):
        raise argparse.ArgumentTypeError("file not found: {}".format(value))
    return os.path.abspath(value)


def parse_iso_datetime(value):
    """Parse a PCE ``created_at`` timestamp into an aware UTC datetime."""
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def include_rows_not_idle(workloads, loaded):
    """Include-list rows that match a workload whose mode is not idle.

    A row is valid when its href matches a workload and its hostname matches
    that workload's full hostname, full name, or short name. Idle matches
    are left out. The returned hostname and href are the workload values,
    and ``enforcement_mode`` is the mode on that workload.
    """
    by_href = {}
    for workload in workloads or []:
        if not isinstance(workload, dict):
            continue
        href = (workload.get("href") or "").strip().lower().rstrip("/")
        if href and href not in by_href:
            by_href[href] = workload
    rows = []
    seen = set()
    for item in (loaded or {}).get("rows") or []:
        href_key = (item.get("href") or "").strip().lower().rstrip("/")
        workload = by_href.get(href_key)
        if workload is None or href_key in seen:
            continue
        if not workload_matches_hostname_and_href(workload, {"rows": [item]}):
            continue
        mode = (workload.get("enforcement_mode") or "").strip()
        if mode.lower() == IDLE_MODE:
            continue
        seen.add(href_key)
        rows.append(
            {
                "hostname": (workload.get("hostname") or "").strip(),
                "href": (workload.get("href") or "").strip(),
                "enforcement_mode": mode,
            }
        )
    return rows


def enforcement_mode_counts(rows):
    """Count rows by the enforcement mode written in the not-idle CSV."""
    counts = {}
    for row in rows or []:
        mode = (row.get("enforcement_mode") or "").strip() or "(blank)"
        counts[mode] = counts.get(mode, 0) + 1
    return counts


def write_not_idle_csv(rows):
    """Write hosts that matched the include list and are not idle."""
    path = run_unique_path(CSV_DIR, "idle_ven_not_idle", ".csv")
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=NOT_IDLE_COLUMNS)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: row.get(key, "") for key in NOT_IDLE_COLUMNS})
    return path


def print_host_identity_lines(hosts):
    """Print one greppable ``hostname  href`` line per host (process order)."""
    for label, href in hosts:
        if href and href != label:
            print("    {}  {}".format(label, href))
        else:
            print("    {}".format(label))


def print_filter_summary(stats):
    """Print how many idle VENs each optional flag matched."""
    print("-" * 72)
    print("Filter summary")
    print("  Idle VENs: {}".format(stats["idle_total"]))
    print("  Workloads source: {}".format(stats.get("workloads_source") or "async API"))

    created = stats.get("created_window")
    if created:
        print(
            "  --created-after / --created-before {}: {} matched".format(
                created["label"], created["matched"]
            )
        )
        extra = []
        if created["skipped_outside"]:
            extra.append("{} outside window".format(created["skipped_outside"]))
        if created["skipped_no_ts"]:
            extra.append("{} with no created_at".format(created["skipped_no_ts"]))
        if extra:
            print("      skipped: {}".format(", ".join(extra)))
    else:
        print("  --created-after / --created-before: not used")

    include = stats.get("include_list")
    if include:
        print(
            "  --include-list: {} matched (kept)  [{} entries in {}]".format(
                include["matched"], include["list_entries"], include["path"]
            )
        )
        if include.get("skipped"):
            print(
                "      skipped: {} not in include list".format(include["skipped"])
            )
    else:
        print("  --include-list: not used")

    exclude = stats.get("exclude_list")
    if exclude:
        print(
            "  --exclude-list: {} matched (skipped)  [{} entries in {}]".format(
                exclude["matched"], exclude["list_entries"], exclude["path"]
            )
        )
    else:
        print("  --exclude-list: not used")

    previous = stats.get("previous_report")
    if previous:
        print(
            "  --previous-report: {} matched (skipped)  [{} entries in {}]".format(
                previous["matched"], previous["list_entries"], previous["path"]
            )
        )
    else:
        print("  --previous-report: not used")

    print("  Processed after filters: {}".format(stats["processed"]))
    print(
        "  Compatibility GET workers: {}".format(
            stats.get("workers") or DEFAULT_WORKERS
        )
    )
    if stats.get("max_memory"):
        print(
            "  Max memory: {}  (flushes: {})".format(
                format_bytes(stats["max_memory"]),
                stats.get("memory_flushes", 0),
            )
        )
    else:
        print("  Max memory: none")
    not_idle = stats.get("not_idle")
    if not_idle is None:
        print("  Entries not in idle mode: not checked (no include list)")
    else:
        print(
            "  Entries not in idle mode: {}".format(not_idle.get("count") or 0)
        )
        for mode, count in sorted((not_idle.get("modes") or {}).items()):
            print("      {}: {}".format(mode, count))
        if not_idle.get("path"):
            print("      CSV: {}".format(not_idle["path"]))
        if not_idle.get("count"):
            print(
                "  Skipped those hosts. Compatibility ran for the idle hosts."
            )
    print("  Compatibility rows exported: {}".format(stats["exported"]))
    print("  Green: {}".format(stats.get("green_count", 0)))
    print(
        "  Warning: {} workloads".format(stats.get("warning_count", 0))
    )
    print_host_identity_lines(stats.get("warning_hosts") or [])
    print(
        "  Error:   {} workloads".format(stats.get("error_count", 0))
    )
    print_host_identity_lines(stats.get("error_hosts") or [])
    print(
        "    qualify_status yellow (warning): {}".format(
            stats.get("yellow_count", 0)
        )
    )
    print(
        "    qualify_status red (error): {}".format(stats.get("red_count", 0))
    )
    print(
        "    empty/missing report or no ven.href (warning): {}".format(
            stats.get("empty_or_missing_count", 0)
        )
    )
    print(
        "    fetch/report errors: {}".format(stats.get("fetch_error_count", 0))
    )
    print(
        "    (Warning = yellow + empty/missing report; "
        "Error = red + GET/parse failures; each workload counted once, "
        "Error wins)"
    )
    if stats.get("support_bundle_enabled"):
        print(
            "  Non-green VEN support reports requested: {}".format(
                stats.get("support_requested", 0)
            )
        )
    else:
        print("  Non-green VEN support bundle: disabled")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Export a workloader-compatible compatibility CSV for idle "
            "managed workloads. Optional filters restrict which idle VENs "
            "get a compatibility_report GET."
        )
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        metavar="N",
        help=(
            "process at most N idle workloads after filters (for testing). "
            "Default: no limit (full production run)."
        ),
    )
    parser.add_argument(
        "--created-after",
        type=parse_created_date,
        default=None,
        metavar="DD-MM-YYYY",
        dest="created_after",
        help=(
            "only idle VENs whose workload created_at is on or after this "
            "UTC date (e.g. 01-07-2026). Combine with --created-before to "
            "define an inclusive period."
        ),
    )
    parser.add_argument(
        "--created-before",
        type=parse_created_date,
        default=None,
        metavar="DD-MM-YYYY",
        dest="created_before",
        help=(
            "only idle VENs whose workload created_at is on or before this "
            "UTC date (e.g. 31-07-2026). Combine with --created-after to "
            "define an inclusive period."
        ),
    )
    parser.add_argument(
        "--include-list",
        type=existing_csv_path,
        default=None,
        metavar="FILE",
        dest="include_list",
        help=(
            "CSV whitelist. Column 1 is the hostname and column 2 is the "
            "href. A workload is kept when the href matches and the hostname "
            "matches as the full hostname, the full name, or the short "
            "hostname or short name (text before the first '.', "
            "case-insensitive). A matched host in another enforcement mode "
            "is skipped and written to idle_ven_not_idle. Compatibility "
            "still runs for the idle hosts. Comma, semicolon, or tab."
        ),
    )
    parser.add_argument(
        "--exclude-list",
        type=existing_csv_path,
        default=None,
        metavar="FILE",
        dest="exclude_list",
        help=(
            "CSV of workloads to skip. Uses the same hostname-and-href "
            "check as --include-list."
        ),
    )
    parser.add_argument(
        "--previous-report",
        type=existing_csv_path,
        default=None,
        metavar="FILE",
        dest="previous_report",
        help=(
            "previous compatibility CSV. Idle VENs that match it by href "
            "and full or short hostname or name are skipped."
        ),
    )
    parser.add_argument(
        "--reuse-workloads",
        nargs="?",
        const=True,
        default=None,
        metavar="FILE",
        dest="reuse_workloads",
        help=(
            "skip the async managed-workloads GET and load a previously "
            "saved JSON. If FILE is omitted, the newest workload JSON in "
            "results/Idle_VEN_Compatibility_Report/json/ or results/shared/ "
            "is used. "
            "Per-VEN compatibility_report GETs still run."
        ),
    )
    parser.add_argument(
        "--workers",
        "--agents",
        type=positive_int,
        default=DEFAULT_WORKERS,
        metavar="N",
        dest="workers",
        help=(
            "parallel workers for the per-VEN compatibility_report GETs "
            "(default: %(default)s). Each worker still paces requests "
            "({}s) and retries HTTP 429.".format(API_CALL_DELAY_SEC)
        ),
    )
    add_timeout_arguments(parser)
    add_cleanup_arguments(parser)
    parser.add_argument(
        "--max-memory",
        type=parse_memory_limit,
        default=None,
        metavar="SIZE",
        help=(
            "soft cap on this process's resident memory. Default 2G. "
            "A bare number is megabytes. Examples: 512M, 4G. 0 disables "
            "the cap. When the process reaches the cap, buffered CSV rows "
            "and raw compatibility reports are written to disk and dropped "
            "from memory so the run can continue. The script does not stop; "
            "every selected VEN is still processed and the final CSV and "
            "JSON are written."
        ),
    )
    parser.add_argument(
        "--non-green-generate-ven-support-bundle",
        action="store_true",
        default=False,
        dest="non_green_support_bundle",
        help=(
            "POST a VEN support-report request for each idle VEN whose "
            "compatibility status is yellow or red. Default: off."
        ),
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    try:
        return run_report(args)
    finally:
        cleanup_tracked_temp_files(args.cleanup_temp)


def run_report(args):
    if (
        args.created_after is not None
        and args.created_before is not None
        and args.created_after.date() > args.created_before.date()
    ):
        print(
            "ERROR: --created-after {} is after --created-before {}".format(
                args.created_after.strftime(CREATED_AFTER_FMT),
                args.created_before.strftime(CREATED_AFTER_FMT),
            )
        )
        return 1

    progress = RunProgress(["sign in", "workloads", "filter", "export"])

    global CSV_PATH, SUPPORT_CSV_PATH, REPORTS_JSON
    CSV_PATH = run_unique_path(CSV_DIR, "idle_ven_compatibility_report", ".csv")
    SUPPORT_CSV_PATH = run_unique_path(
        CSV_DIR, "ven_support_report_requests", ".csv"
    )
    REPORTS_JSON = run_unique_path(JSON_DIR, "compatibility_reports.json")

    print("=" * 72)
    print("Idle VEN Compatibility Report (workloader-compatible)")
    print("=" * 72)
    print("Compatibility CSV: {}".format(CSV_PATH))
    if args.non_green_support_bundle:
        print("Support-request CSV: {}".format(SUPPORT_CSV_PATH))
        print("Non-green VEN support bundle: enabled (yellow + red)")
    else:
        print("Non-green VEN support bundle: disabled")
    if args.sync_timeout:
        print("Sync timeout: {}s".format(args.sync_timeout))
    else:
        print("Sync timeout: disabled")
    if args.async_timeout:
        print("Async timeout: {}s".format(args.async_timeout))
    else:
        print("Async timeout: disabled")
    if args.download_timeout:
        print("Download timeout: {}s".format(args.download_timeout))
    else:
        print("Download timeout: disabled")
    print(
        "Compatibility GET workers: {} (alias --agents)".format(args.workers)
    )
    if args.max_memory is None:
        args.max_memory = DEFAULT_MAX_MEMORY
    if args.max_memory:
        print(
            "Max memory: {} (at the cap, flush buffered results to disk "
            "and continue)".format(format_bytes(args.max_memory))
        )
    else:
        print("Max memory: none")
    print_last_collection(
        JSON_DIR,
        WORKLOADS_BASENAME,
        "workloads",
        "--reuse-workloads",
        reusing=args.reuse_workloads is not None,
    )

    config = get_credentials_and_config()
    if not config:
        print("Failed to load config")
        return 1

    session_user, session_token, _base_url = authenticate_and_get_tokens(config)
    if not all([session_user, session_token]):
        print("Authentication failed")
        return 1
    progress.complete("sign in")

    if args.reuse_workloads is not None:
        if args.reuse_workloads is True:
            workloads_path = find_latest_collection(JSON_DIR, WORKLOADS_BASENAME)
        else:
            workloads_path = os.path.abspath(args.reuse_workloads)
        if not workloads_path or not os.path.isfile(workloads_path):
            print(
                "ERROR: --reuse-workloads file not found: {}".format(
                    workloads_path
                    or os.path.join(JSON_DIR, WORKLOADS_BASENAME)
                )
            )
            print(
                "       Run once without this flag to download managed "
                "workloads, or pass the path to a saved workloads JSON."
            )
            return 1
        print("Reusing previously downloaded workloads (skipping async GET)")
        print("  File: {}".format(workloads_path))
        if args.reuse_workloads is True:
            print("  (newest workload JSON in {} or results/shared)".format(
                JSON_DIR
            ))
        try:
            with open(workloads_path, encoding="utf-8") as f:
                raw = json.load(f)
            workloads = parse_async_collection(raw)
        except (ValueError, RuntimeError, OSError) as e:
            print("ERROR: could not load workloads from {}: {}".format(workloads_path, e))
            return 1
        workloads_source = "reused {}".format(workloads_path)
        print("  Loaded {} workload object(s)".format(len(workloads)))
    else:
        print("Fetching managed workloads (async)...")
        workloads_json = track_temp_file(
            run_unique_path(JSON_DIR, WORKLOADS_BASENAME)
        )
        raw = getManagedWorkloadsASyncAPI(
            session_user,
            session_token,
            config["pce_fqdn"],
            config["pce_port"],
            config["api_version"],
            config["org_id"],
            config["api_workloads_url"],
            config["ssl_verify"],
            workloads_json,
            async_timeout=args.async_timeout,
            sync_timeout=args.sync_timeout,
            download_timeout=args.download_timeout,
        )
        workloads = parse_async_collection(raw)
        workloads_source = "async API -> {}".format(workloads_json)
    progress.complete("workloads")

    include = None
    not_idle_rows = []
    if args.include_list:
        include = load_hostname_href_rows(args.include_list)
        not_idle_rows = include_rows_not_idle(workloads, include)

    managed_count = len(workloads)
    idle = [
        wl
        for wl in workloads
        if (wl.get("enforcement_mode") or "").lower() == IDLE_MODE
    ]
    # Drop non-idle workloads so they do not sit in memory for the whole run.
    del workloads
    gc.collect()
    idle_total = len(idle)
    print("  Managed workloads: {}".format(managed_count))
    print("  Idle enforcement:  {}".format(idle_total))

    filter_stats = {
        "idle_total": idle_total,
        "workloads_source": workloads_source,
        "created_window": None,
        "include_list": None,
        "exclude_list": None,
        "previous_report": None,
        "not_idle": None,
        "processed": 0,
        "exported": 0,
        "workers": args.workers,
    }

    if args.include_list:
        if not_idle_rows:
            not_idle_path = write_not_idle_csv(not_idle_rows)
            print(
                "WARN: {} include-list host(s) are present and not in idle mode.".format(
                    len(not_idle_rows)
                )
            )
            print("Skipped those hosts. Compatibility continues for idle hosts.")
            print("Not-idle hosts -> {}".format(not_idle_path))
            filter_stats["not_idle"] = {
                "count": len(not_idle_rows),
                "path": not_idle_path,
                "modes": enforcement_mode_counts(not_idle_rows),
            }
        else:
            filter_stats["not_idle"] = {
                "count": 0,
                "path": "",
                "modes": {},
            }

    if args.created_after is not None or args.created_before is not None:
        lower = args.created_after
        # Inclusive end date: keep timestamps until the start of the next UTC day.
        upper = (
            args.created_before + timedelta(days=1)
            if args.created_before is not None
            else None
        )
        kept = []
        skipped_no_ts = 0
        skipped_outside = 0
        for wl in idle:
            created = parse_iso_datetime(wl.get("created_at"))
            if created is None:
                skipped_no_ts += 1
                continue
            if lower is not None and created < lower:
                skipped_outside += 1
                continue
            if upper is not None and created >= upper:
                skipped_outside += 1
                continue
            kept.append(wl)
        idle = kept
        if lower is not None and args.created_before is not None:
            window = "{} .. {} (UTC, inclusive)".format(
                lower.strftime(CREATED_AFTER_FMT),
                args.created_before.strftime(CREATED_AFTER_FMT),
            )
        elif lower is not None:
            window = "on/after {} (UTC)".format(lower.strftime(CREATED_AFTER_FMT))
        else:
            window = "on/before {} (UTC)".format(
                args.created_before.strftime(CREATED_AFTER_FMT)
            )
        print(
            "  Created {}: {}  (skipped {} outside window, {} with no created_at)".format(
                window,
                len(idle),
                skipped_outside,
                skipped_no_ts,
            )
        )
        filter_stats["created_window"] = {
            "label": window,
            "matched": len(idle),
            "skipped_outside": skipped_outside,
            "skipped_no_ts": skipped_no_ts,
        }

    if args.include_list:
        before = len(idle)
        idle = [
            wl for wl in idle if workload_matches_hostname_and_href(wl, include)
        ]
        print(
            "  Include list {}: {} remaining  (skipped {})".format(
                args.include_list, len(idle), before - len(idle)
            )
        )
        filter_stats["include_list"] = {
            "path": args.include_list,
            "list_entries": include["entries"],
            "matched": len(idle),
            "skipped": before - len(idle),
        }

    if args.exclude_list:
        exclude = load_hostname_href_rows(args.exclude_list)
        before = len(idle)
        idle = [
            wl
            for wl in idle
            if not workload_matches_hostname_and_href(wl, exclude)
        ]
        print(
            "  Exclusion list {}: {} remaining  (skipped {})".format(
                args.exclude_list, len(idle), before - len(idle)
            )
        )
        filter_stats["exclude_list"] = {
            "path": args.exclude_list,
            "list_entries": exclude["entries"],
            "matched": before - len(idle),
        }

    if args.previous_report:
        previous = load_hostname_href_rows(args.previous_report)
        before = len(idle)
        idle = [
            wl
            for wl in idle
            if not workload_matches_hostname_and_href(wl, previous)
        ]
        print(
            "  Previous report {}: {} remaining  (skipped {})".format(
                args.previous_report, len(idle), before - len(idle)
            )
        )
        filter_stats["previous_report"] = {
            "path": args.previous_report,
            "list_entries": previous["entries"],
            "matched": before - len(idle),
        }

    filtered_count = len(idle)
    if args.limit is not None and args.limit > 0:
        idle = idle[: args.limit]
    limit_note = ""
    if args.limit and filtered_count > len(idle):
        limit_note = " (processing first {} via --limit)".format(len(idle))
    print("  Idle after filters: {}{}".format(len(idle), limit_note))
    progress.add(len(idle), "compatibility")
    progress.complete("filter")
    label_columns = discover_label_columns(idle)
    csv_fieldnames = build_csv_columns(label_columns)
    print("  Label columns:     {}".format(", ".join(label_columns)))
    print(
        "  Compatibility GET workers: {}  ({}s pace per worker)".format(
            args.workers, API_CALL_DELAY_SEC
        )
    )
    print("  API call delay:    {}s".format(API_CALL_DELAY_SEC))
    print("  Checkpoint every:  {} rows".format(SAVE_EVERY_N_ROWS))
    print(
        "  Max idle limit:    {}".format(
            args.limit if args.limit else "none (full run)"
        )
    )
    print(
        "  Max memory:        {}".format(
            format_bytes(args.max_memory) if args.max_memory else "none"
        )
    )
    filter_stats["processed"] = len(idle)
    filter_stats["workers"] = args.workers
    filter_stats["max_memory"] = args.max_memory

    buffer = ReportBuffer(args.max_memory, csv_fieldnames)
    support_requests = []
    # Write header immediately so the output file exists even if the run is
    # interrupted before the first row.
    save_checkpoint(
        buffer.rows, buffer.raw_reports, csv_fieldnames, reason="start"
    )

    def record_row(row):
        buffer.add_row(row)

    def emit_row_status(row):
        status = row.get("status") or ""
        detail = row.get(DETAIL_COLUMN) or ""
        severity = classify_warning_vs_error(
            status, row.get(ISSUE_KIND_KEY)
        )
        if detail:
            prefix = "ERROR" if severity == "error" else "WARN"
            emit("    {}: {}".format(prefix, detail))
        emit("    status={}".format(status))

    def handle_completed(item, done):
        hostname = item["hostname"]
        workload_href = item["workload_href"]
        ven_href = item["ven_href"]
        workload = item["workload"]
        progress.complete("compatibility")
        emit(
            "  [{}/{}] reviewing compatibility report for {} - {}".format(
                done, len(idle), hostname, workload_href
            )
        )

        def load_services(target):
            try:
                fetch_workload_service_report(
                    target,
                    session_user,
                    session_token,
                    config,
                    args.sync_timeout,
                )
            except Exception as exc:
                emit(
                    "    WARN: workload service report failed for {} ({}) - {}".format(
                        hostname, workload_href, exc
                    )
                )

        if item.get("skipped") == "no_ven":
            row = build_issue_row(
                workload,
                label_columns,
                status="warning",
                detail="no ven.href",
                issue_kind="no_ven",
                pce_fqdn=config.get("pce_fqdn"),
                pce_port=config.get("pce_port"),
                service_loader=load_services,
            )
            emit_row_status(row)
            record_row(row)
            return

        if item["error"]:
            error_payload = {"error": item["error"]}
            buffer.add_report(ven_href, error_payload)
            row = build_issue_row(
                workload,
                label_columns,
                status="error",
                detail="error fetching compatibility report for {} ({}) - {}".format(
                    hostname, workload_href, item["error"]
                ),
                issue_kind="fetch_error",
                raw_data=json.dumps(error_payload, separators=(",", ":")),
                pce_fqdn=config.get("pce_fqdn"),
                pce_port=config.get("pce_port"),
                service_loader=load_services,
            )
            emit_row_status(row)
            record_row(row)
            return

        report = item.get("report")
        item["report"] = None
        buffer.add_report(ven_href, report)

        row = build_row(
            workload,
            report,
            label_columns,
            pce_fqdn=config.get("pce_fqdn"),
            pce_port=config.get("pce_port"),
            service_loader=load_services,
        )
        emit_row_status(row)
        record_row(row)

        status = (row.get("status") or "").strip().lower()
        if (
            args.non_green_support_bundle
            and status != GREEN_STATUS
            and status in SUPPORT_BUNDLE_STATUSES
        ):
            try:
                http_code, _body = requestVenSupportReport(
                    session_user,
                    session_token,
                    config["pce_fqdn"],
                    config["pce_port"],
                    config["api_version"],
                    config["org_id"],
                    ven_href,
                    config["ssl_verify"],
                    request_delay=API_CALL_DELAY_SEC,
                    timeout=args.sync_timeout,
                )
                support_requests.append(
                    {
                        "hostname": hostname,
                        "ven_href": ven_href,
                        "http_code": http_code,
                    }
                )
                emit("    support report requested: HTTP {}".format(http_code))
            except Exception as exc:
                http_code = ""
                response = getattr(exc, "response", None)
                if response is not None:
                    http_code = getattr(response, "status_code", "") or ""
                support_requests.append(
                    {
                        "hostname": hostname,
                        "ven_href": ven_href,
                        "http_code": http_code,
                    }
                )
                emit(
                    "    WARN: support report request failed for {} ({}) "
                    "HTTP {} - {}".format(
                        hostname, ven_href, http_code or "n/a", exc
                    )
                )

    pool_workers = min(args.workers, len(idle)) if idle else args.workers
    with ThreadPoolExecutor(max_workers=max(pool_workers, 1)) as pool:
        futures = {
            pool.submit(
                fetch_compatibility_report,
                workload,
                session_user,
                session_token,
                config,
                args.sync_timeout,
            ): workload
            for workload in idle
        }
        done = 0
        for future in as_completed(futures):
            done += 1
            try:
                item = future.result()
            except Exception as exc:
                workload = futures[future]
                item = {
                    "workload": workload,
                    "hostname": workload.get("hostname", "") or "",
                    "workload_href": workload.get("href", "") or "",
                    "ven_href": extract_ven_href(workload),
                    "report": None,
                    "error": str(exc),
                    "skipped": None,
                }
            handle_completed(item, done)
            del futures[future]
            del item

    buffer.finish()
    progress.complete("export")
    exported = buffer.rows_written + len(buffer.rows)
    print("-" * 72)
    if exported:
        print(
            "{} compatibility report row(s) exported -> {}".format(
                exported, CSV_PATH
            )
        )
    else:
        print("no workloads processed for provided query.")
        print("Header-only CSV written -> {}".format(CSV_PATH))
    if args.max_memory:
        print(
            "Memory flushes: {} (limit {})".format(
                buffer.flush_count, format_bytes(args.max_memory)
            )
        )

    if args.non_green_support_bundle:
        write_support_request_csv(support_requests, SUPPORT_CSV_PATH)
        print(
            "{} non-green VEN support report request(s) -> {}".format(
                len(support_requests), SUPPORT_CSV_PATH
            )
        )
    print("Raw reports -> {}".format(REPORTS_JSON))
    outcomes = buffer.outcomes
    filter_stats["exported"] = exported
    filter_stats["memory_flushes"] = buffer.flush_count
    filter_stats["green_count"] = outcomes["green"]
    filter_stats["warning_count"] = outcomes["warning"]
    filter_stats["error_count"] = outcomes["error"]
    filter_stats["warning_hosts"] = outcomes["warning_hosts"]
    filter_stats["error_hosts"] = outcomes["error_hosts"]
    filter_stats["yellow_count"] = outcomes["yellow"]
    filter_stats["red_count"] = outcomes["red"]
    filter_stats["empty_or_missing_count"] = outcomes["empty_or_missing_report"]
    filter_stats["fetch_error_count"] = outcomes["fetch_error"]
    filter_stats["support_requested"] = len(support_requests)
    filter_stats["support_bundle_enabled"] = args.non_green_support_bundle
    print_filter_summary(filter_stats)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
