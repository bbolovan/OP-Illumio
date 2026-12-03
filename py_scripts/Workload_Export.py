"""Workload export (workloader ``wkld-export`` compatible CSV).

Fetches all workloads and all labels via the existing async PCE helpers,
merges label hrefs onto each workload, and writes one CSV with the same
column layout as workloader's ``wkld-export``:

https://github.com/brian1917/workloader/blob/master/cmd/wkldexport/

Usage::

    python py_scripts/Workload_Export.py
    python py_scripts/Workload_Export.py --limit 500
    python py_scripts/Workload_Export.py --reuse-workloads --reuse-labels
    python py_scripts/Workload_Export.py --cleanup-temp
    python py_scripts/Workload_Export.py --sync-timeout 90 --async-timeout 1800 --download-timeout 1200
    python py_scripts/Workload_Export.py --managed-only --ven-type server
    python py_scripts/Workload_Export.py --ven-type endpoint --enforcement-mode idle
    python py_scripts/Workload_Export.py --label Web --label Prod
    python py_scripts/Workload_Export.py --include-list include.csv
    python py_scripts/Workload_Export.py --prepare-idle-compat-input hostnames.csv
    python py_scripts/Workload_Export.py --prepare-enforcement-input hostnames.csv --desired-enforcement-mode visibility_only
    python py_scripts/Workload_Export.py --prepare-suspend-input hostnames.csv
    python py_scripts/Workload_Export.py --prepare-clear-suspension-input hostnames.csv
    python py_scripts/Workload_Export.py --check-workload-present hostnames.csv
    python py_scripts/Workload_Export.py --created-after 2026-01-01
    python py_scripts/Workload_Export.py --last-heartbeat-after 2026-08-01 --last-heartbeat-before 2026-08-22
    python py_scripts/Workload_Export.py --name web --online true
    python py_scripts/Workload_Export.py --result-filename-prepend CHG001

    ./execute/Workload_Export/Workload_Export.sh
    execute\\Workload_Export\\Workload_Export.bat

Output::

    results/Workload_Export/
      csv/workloader-wkld-export_YYYYMMDD_HHMMSS_<pid>.csv   (final)
      csv/idle_ven_include_YYYYMMDD_HHMMSS_<pid>.csv         (optional helper)
      csv/idle_ven_include_not_idle_YYYYMMDD_HHMMSS_<pid>.csv
      csv/ven_enforcement_input_YYYYMMDD_HHMMSS_<pid>.csv    (optional helper)
      csv/ven_suspend_input_YYYYMMDD_HHMMSS_<pid>.csv      (optional helper)
      csv/ven_clear_suspension_input_YYYYMMDD_HHMMSS_<pid>.csv
      csv/workload_present_on_pce_YYYYMMDD_HHMMSS_<pid>.csv (optional check)
      json/workloads_YYYYMMDD_HHMMSS_<pid>.json              (intermediate)
      json/labels_YYYYMMDD_HHMMSS_<pid>.json                 (intermediate)

    ``--result-filename-prepend TEXT`` is added to the front of every CSV
    name (not the JSON downloads). Spaces and other characters that are
    not letters or digits become ``-``. ``CHG001`` produces
    ``CHG001_workloader-wkld-export_<stamp>_<pid>.csv``. The helper CSVs,
    including ``*_unmatched.csv``, get the same prefix.

The two JSON downloads carry the run's timestamp + pid so several operators
can run this export at the same time without reading or overwriting each
other's half-written data. Each JSON name keeps only the two newest copies
automatically; CSV files are not trimmed. ``--cleanup-temp`` removes the two
JSON files this run created (and only those) once the CSV is written.
"""

import argparse
import csv
import ipaddress
import json
import os
import re
import sys
from datetime import datetime, timezone
from urllib.parse import quote, urlparse

import requests
import urllib3

sys.path.insert(
    0,
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
)

from core_py.workload_list import (
    load_include_list,
    short_name_key as _short_name_key,
    workload_on_include_list,
)
from core_py.run_progress import RunProgress
from core_py.functions import (
    add_cleanup_arguments,
    add_timeout_arguments,
    authenticate_and_get_tokens,
    cleanup_tracked_temp_files,
    find_latest_collection,
    print_last_collection,
    publish_shared_json,
    getAllLabelsASyncAPI,
    getAllWorkloadsASyncAPI,
    get_credentials_and_config,
    get_results_dir,
    parse_async_collection,
    run_unique_path,
    track_temp_file,
)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

RESULTS_DIR = get_results_dir(__file__)
CSV_DIR = os.path.join(RESULTS_DIR, "csv")
JSON_DIR = os.path.join(RESULTS_DIR, "json")
os.makedirs(CSV_DIR, exist_ok=True)
os.makedirs(JSON_DIR, exist_ok=True)

# Sanitized ``--result-filename-prepend`` for this run. Empty means the
# CSV names stay as they are. Set in ``run_export`` before any CSV write.
RESULT_FILENAME_PREPEND = ""

# Intermediate downloads are named per run (``<basename>_<stamp>_<pid>.json``)
# so concurrent operators cannot read or overwrite each other's data.
WORKLOADS_BASENAME = "workloads.json"
LABELS_BASENAME = "labels.json"

VEN_TYPE_CHOICES = ("server", "endpoint", "containerized")
ENFORCEMENT_CHOICES = ("idle", "visibility_only", "selective", "full")
HOSTNAME_LIST_COLUMNS = ("hostname", "host", "name")
IDLE_COMPAT_INPUT_COLUMNS = ["hostname", "href"]
NOT_IDLE_COLUMNS = ["hostname", "href", "enforcement_mode"]
ENFORCEMENT_INPUT_COLUMNS = ["hostname", "href", "enforcement_mode"]
SUSPEND_INPUT_COLUMNS = ["hostname", "href", "suspend_action"]
SUSPEND_ACTION_SUSPEND = "suspend"
SUSPEND_ACTION_ACTIVE = "active"
PRESENCE_COLUMNS = [
    "hostname",
    "name",
    "href",
    "pce_url",
    "ven_href",
    "managed_workload_check",
    "managed_workload_count",
    "managed_workload_found",
    "first_managed_workload_href",
    "unmanaged_workload_check",
    "unmanaged_workload_count",
    "first_unmanaged_workload_href",
    "present_on_pce",
]

# Fixed columns from workloader cmd/wkldexport/headers.go AllHeaders.
# Label keys (in use) are inserted immediately after ``href``.
HEADERS_BEFORE_LABELS = [
    "hostname",
    "name",
    "interfaces",
    "public_ip",
    "distinguished_name",
    "ip_with_default_gw",
    "netmask_of_ip_with_def_gw",
    "default_gw",
    "default_gw_network",
    "href",
]

HEADERS_AFTER_LABELS = [
    "description",
    "enforcement",
    "online",
    "agent_status",
    "security_policy_sync_state",
    "security_policy_applied_at",
    "hours_since_last_policy_applied_at",
    "security_policy_received_at",
    "security_policy_refresh_at",
    "last_heartbeat_on",
    "hours_since_last_heartbeat",
    "os_id",
    "os_detail",
    "ransomware_exposure",
    "protection_coverage_score",
    "ven_href",
    "agent_version",
    "agent_id",
    "active_pce_fqdn",
    "service_provider",
    "data_center",
    "data_center_zone",
    "cloud_instance_id",
    "created_at",
    "agent_health",
    "visibility",
    "spn",
    "managed",
    "external_data_set",
    "external_data_reference",
]

# Header names / aliases that collide with a label key (workloader then
# prefixes label columns with ``label:``).
RESERVED_HEADER_ALIASES = {
    "hostname",
    "host",
    "host_name",
    "host name",
    "name",
    "interfaces",
    "interface",
    "ifaces",
    "iface",
    "ip",
    "ip_address",
    "ips",
    "public_ip",
    "distinguished_name",
    "ip_with_default_gw",
    "netmask_of_ip_with_def_gw",
    "default_gw",
    "default_gw_network",
    "href",
    "description",
    "desc",
    "enforcement",
    "online",
    "agent_status",
    "security_policy_sync_state",
    "security_policy_applied_at",
    "hours_since_last_policy_applied_at",
    "security_policy_received_at",
    "security_policy_refresh_at",
    "last_heartbeat_on",
    "hours_since_last_heartbeat",
    "os_id",
    "os_detail",
    "ransomware_exposure",
    "protection_coverage_score",
    "ven_href",
    "agent_version",
    "agent_id",
    "active_pce_fqdn",
    "service_provider",
    "data_center",
    "data_center_zone",
    "cloud_instance_id",
    "created_at",
    "agent_health",
    "visibility",
    "spn",
    "managed",
    "external_data_set",
    "external_data_reference",
    "vuln_exposure_score",
    "num_vulns",
    "max_vuln_score",
    "vuln_score",
    "vuln_port_exposure",
    "any_ip_vuln_exposure",
    "ip_list_vuln_exposure",
}


def parse_iso_datetime(value):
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


def hours_since_float(iso_ts):
    """Match illumioapi ``HoursSinceLastHeartBeat`` / ``HoursSinceLastPolicyAAppliedAt``.

    Returns ``-9999.0`` when the timestamp is missing or unparseable.
    """
    parsed = parse_iso_datetime(iso_ts)
    if parsed is None:
        return -9999.0
    return (datetime.now(timezone.utc) - parsed).total_seconds() / 3600.0


def format_go_float(value):
    """Match Go ``fmt.Sprintf("%f", value)`` (always 6 decimal places)."""
    return "{:f}".format(float(value))


def text(value):
    if value is None:
        return ""
    return str(value)


def get_mode(workload):
    """Match illumioapi ``Workload.GetMode`` for PCE 20.2+."""
    enforcement = text(workload.get("enforcement_mode"))
    ven = workload.get("ven") if isinstance(workload.get("ven"), dict) else {}
    ven_href = ven.get("href") or ""
    spn = text(workload.get("service_principal_name"))
    if enforcement:
        if not ven_href and not spn:
            return "unmanaged"
        return enforcement
    agent = workload.get("agent") if isinstance(workload.get("agent"), dict) else {}
    if not (agent.get("href") or "") and not spn:
        return "unmanaged"
    return enforcement


def get_visibility_level(workload):
    """Match illumioapi ``Workload.GetVisibilityLevel``."""
    if get_mode(workload) == "unmanaged":
        return "unmanaged"
    raw = text(workload.get("visibility_level"))
    return {
        "flow_summary": "blocked_allowed",
        "flow_drops": "blocked",
        "flow_off": "off",
    }.get(raw, raw)


def pce_host(fqdn):
    """Hostname from ``https://host:443`` / ``https://host`` config values."""
    raw = (fqdn or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    return parsed.hostname or ""


DEFAULT_PCE_UI_URL = "https://pce.example.com:443"


def workload_ui_url(href, pce_ui_url):
    """Browser link to the workload details page.

    ``pce_ui_url`` is the PCE UI URL. The workload id, the last segment of
    the API href, is appended as ``/#/workloads/<workload-id>``.
    """
    workload_id = href_id(href)
    base = (pce_ui_url or "").strip().rstrip("/")
    if not workload_id or not base:
        return ""
    return "{}/#/workloads/{}".format(base, workload_id)


def sanitize_result_filename_prepend(value):
    """Keep letters, digits, and ``-``. Other characters become ``-``.

    Runs of spaces or special characters collapse to one dash. Leading and
    trailing dashes are removed. An empty result means "do not prepend".
    """
    text = "" if value is None else str(value).strip()
    if not text:
        return ""
    cleaned = re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-")
    return cleaned


def csv_output_path(stem):
    """Run-unique CSV path, with the optional filename prepend."""
    if RESULT_FILENAME_PREPEND:
        stem = "{}_{}".format(RESULT_FILENAME_PREPEND, stem)
    return run_unique_path(CSV_DIR, stem, ".csv")


def href_id(href):
    if not href:
        return ""
    return href.rstrip("/").split("/")[-1]


def load_json_collection(path):
    with open(path, encoding="utf-8") as f:
        raw = json.load(f)
    return parse_async_collection(raw)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Export all PCE workloads to a workloader wkld-export compatible CSV."
        )
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        metavar="N",
        help="export at most N non-deleted workloads (for testing).",
    )
    parser.add_argument(
        "--result-filename-prepend",
        "-result-filename-prepend",
        default="",
        metavar="TEXT",
        dest="result_filename_prepend",
        help=(
            "text placed at the start of every result CSV filename. "
            "Spaces and other characters that are not letters or digits "
            "are replaced with '-'. Example: CHG001 writes "
            "CHG001_workloader-wkld-export_<stamp>_<pid>.csv. "
            "The same prefix is used for the helper CSVs. "
            "JSON downloads are not renamed."
        ),
    )
    parser.add_argument(
        "--reuse-workloads",
        nargs="?",
        const=True,
        default=None,
        metavar="FILE",
        help=(
            "skip the async workloads GET and load a previously saved JSON. "
            "With no FILE, the newest workloads JSON in "
            "results/Workload_Export/json/ or results/shared/ is used."
        ),
    )
    parser.add_argument(
        "--reuse-labels",
        nargs="?",
        const=True,
        default=None,
        metavar="FILE",
        help=(
            "skip the async labels GET and load a previously saved JSON. "
            "With no FILE, the newest labels JSON in "
            "results/Workload_Export/json/ or results/shared/ is used."
        ),
    )
    filters = parser.add_argument_group(
        "workload filters",
        "Applied on the PCE GET when possible, then again locally "
        "(so --reuse-workloads still honors them). Label matches use OR.",
    )
    filters.add_argument(
        "--managed-only",
        action="store_true",
        help="only managed workloads (GET managed=true).",
    )
    filters.add_argument(
        "--name",
        metavar="TEXT",
        help=(
            "GET name=TEXT. Partial match on the workload name "
            "(case-insensitive locally)."
        ),
    )
    filters.add_argument(
        "--online",
        type=parse_online_flag,
        metavar="true|false",
        help="GET online=true|false. Omit to include both.",
    )
    filters.add_argument(
        "--ven-type",
        action="append",
        choices=VEN_TYPE_CHOICES,
        dest="ven_type",
        metavar="TYPE",
        help=(
            "only workloads whose VEN type is this value "
            "(server, endpoint, containerized). Repeat for OR."
        ),
    )
    filters.add_argument(
        "--label",
        action="append",
        default=[],
        dest="label",
        metavar="NAME",
        type=parse_label_arg,
        help=(
            "label value/name to match (looked up in the labels export to "
            "get key + href for the GET). Repeatable; OR. "
            "Optional KEY=NAME if the same name exists on more than one key."
        ),
    )
    filters.add_argument(
        "--enforcement-mode",
        action="append",
        choices=ENFORCEMENT_CHOICES,
        dest="enforcement_mode",
        metavar="MODE",
        help=(
            "only this enforcement mode (idle, visibility_only, selective, "
            "full). Repeat for OR."
        ),
    )
    filters.add_argument(
        "--include-list",
        type=existing_csv_path,
        default=None,
        metavar="FILE",
        dest="include_list",
        help=(
            "optional CSV whitelist (same check as Idle VEN Compatibility "
            "Report --include-list). Column 1 is the hostname. Column 2 is "
            "an optional href. A workload is kept when its short hostname "
            "or short name (case-insensitive text before '.') or its href "
            "matches a row. Omit to export all workloads that pass the "
            "other filters."
        ),
    )
    filters.add_argument(
        "--created-after",
        type=parse_created_after,
        metavar="YYYY-MM-DD",
        help=(
            "only workloads whose created_at is on or after this UTC date "
            "(start of day). Applied locally; the GET has no created_at filter."
        ),
    )
    filters.add_argument(
        "--last-heartbeat-after",
        type=parse_heartbeat_gte,
        metavar="YYYY-MM-DD",
        dest="last_heartbeat_after",
        help=(
            "GET last_heartbeat_on[gte]. Date-only is 00:00:00 UTC; "
            "ISO-8601 is also accepted. Applied on the GET and locally."
        ),
    )
    filters.add_argument(
        "--last-heartbeat-before",
        type=parse_heartbeat_lte,
        metavar="YYYY-MM-DD",
        dest="last_heartbeat_before",
        help=(
            "GET last_heartbeat_on[lte]. Date-only is 23:59:59 UTC; "
            "ISO-8601 is also accepted. Applied on the GET and locally."
        ),
    )
    prepare = parser.add_argument_group(
        "prepare helper CSVs",
        "Resolve a hostname list and write an extra CSV. The Idle VEN, "
        "enforcement, suspend, and clear-suspension helpers match managed "
        "workloads only. --check-workload-present counts managed and "
        "unmanaged workloads.",
    )
    prepare.add_argument(
        "--prepare-idle-compat-input",
        type=existing_csv_path,
        default=None,
        metavar="FILE",
        dest="prepare_idle_compat_input",
        help=(
            "hostname CSV (column hostname, one value per line). A hostname "
            "with a dot is matched to the full hostname or name first, then "
            "to the short name (text before the first '.'). A hostname with "
            "no dot matches that short name. Writes hostname,href for "
            "managed workloads whose enforcement mode is idle. Hosts that "
            "are present in another mode are left out of that file and "
            "written to idle_ven_include_not_idle."
        ),
    )
    prepare.add_argument(
        "--prepare-enforcement-input",
        type=existing_csv_path,
        default=None,
        metavar="FILE",
        dest="prepare_enforcement_input",
        help=(
            "hostname CSV (column hostname, one value per line). A hostname "
            "with a dot is matched to the full hostname or name first, then "
            "to the short name (text before the first '.'). A hostname with "
            "no dot matches that short name. Writes "
            "hostname,href,enforcement_mode for the VEN enforcement-change "
            "script. Requires --desired-enforcement-mode."
        ),
    )
    prepare.add_argument(
        "--prepare-suspend-input",
        type=existing_csv_path,
        default=None,
        metavar="FILE",
        dest="prepare_suspend_input",
        help=(
            "hostname CSV (column hostname, one value per line). A hostname "
            "with a dot is matched to the full hostname or name first, then "
            "to the short name (text before the first '.'). A hostname with "
            "no dot matches that short name. Writes "
            "hostname,href,suspend_action with suspend_action suspend for "
            "managed_workload_operations.py --operation pce_suspend --input."
        ),
    )
    prepare.add_argument(
        "--prepare-clear-suspension-input",
        type=existing_csv_path,
        default=None,
        metavar="FILE",
        dest="prepare_clear_suspension_input",
        help=(
            "hostname CSV (column hostname, one value per line). Matching "
            "is the same as --prepare-suspend-input. Writes "
            "hostname,href,suspend_action with suspend_action active for "
            "managed_workload_operations.py --operation pce_clear_suspension "
            "--input."
        ),
    )
    prepare.add_argument(
        "--pce-ui-url",
        default=DEFAULT_PCE_UI_URL,
        metavar="URL",
        dest="pce_ui_url",
        help=(
            "PCE UI URL used for the workload details link "
            "(default: %(default)s). The workload id is appended as "
            "/#/workloads/<workload-id>."
        ),
    )
    prepare.add_argument(
        "--check-workload-present",
        type=existing_csv_path,
        default=None,
        metavar="FILE",
        dest="check_workload_present",
        help=(
            "CSV of hostnames to check on the PCE (column hostname, one "
            "value per line). Each value is matched on the short name "
            "(text before the first '.') against the workload hostname or "
            "name. Writes hostname, name, href, a PCE UI link, VEN href, "
            "managed and unmanaged match counts, and whether the host is "
            "present."
        ),
    )
    prepare.add_argument(
        "--desired-enforcement-mode",
        choices=ENFORCEMENT_CHOICES,
        default=None,
        dest="desired_enforcement_mode",
        metavar="MODE",
        help=(
            "enforcement mode written into the "
            "--prepare-enforcement-input CSV (idle, visibility_only, "
            "selective, full). Required with --prepare-enforcement-input."
        ),
    )
    add_timeout_arguments(parser)
    add_cleanup_arguments(parser)
    return parser.parse_args(argv)


def existing_csv_path(value):
    if not os.path.isfile(value):
        raise argparse.ArgumentTypeError("file not found: {}".format(value))
    return os.path.abspath(value)


def _detect_csv_delimiter(sample):
    """Pick comma, semicolon, or tab from the first non-empty line.

    Excel in many EU locales exports ``hostname;href`` rather than commas.
    """
    line = ""
    for raw in sample.splitlines():
        if raw.strip():
            line = raw
            break
    if not line:
        return ","
    counts = {",": line.count(","), ";": line.count(";"), "\t": line.count("\t")}
    delimiter = max(counts, key=counts.get)
    return delimiter if counts[delimiter] else ","


def is_managed_workload(workload):
    """True when the PCE marks the workload managed, or a VEN/agent is present."""
    if workload.get("managed"):
        return True
    agent = workload.get("agent") if isinstance(workload.get("agent"), dict) else {}
    ven = workload.get("ven") if isinstance(workload.get("ven"), dict) else {}
    return bool((agent.get("href") or "") or (ven.get("href") or ""))


def load_hostname_column(path):
    """Load hostnames from a one-column CSV (header ``hostname``).

    Extra columns are ignored. ``host`` / ``name`` headers are accepted as
    aliases. A header-less single column is treated as hostnames. Order is
    preserved; duplicates are dropped case-insensitively.
    """
    with open(path, newline="", encoding="utf-8-sig") as handle:
        sample = handle.read(8192)
        handle.seek(0)
        delimiter = _detect_csv_delimiter(sample)
        rows = list(csv.reader(handle, delimiter=delimiter))

    hostnames = []
    seen = set()
    if not rows:
        print(
            "WARNING: no hostname entries parsed from {} "
            "(empty file). Expected a hostname column, one value per line.".format(
                path
            )
        )
        return {
            "path": path,
            "delimiter": delimiter,
            "hostnames": hostnames,
        }

    header = [(cell or "").strip().lower() for cell in rows[0]]
    col_index = 0
    start = 0
    for index, name in enumerate(header):
        if name in HOSTNAME_LIST_COLUMNS:
            col_index = index
            start = 1
            break
    for row in rows[start:]:
        if not row:
            continue
        value = (row[col_index] if col_index < len(row) else "").strip()
        if not value:
            continue
        key = value.lower()
        if key in seen:
            continue
        seen.add(key)
        hostnames.append(value)

    if not hostnames:
        size = os.path.getsize(path)
        print(
            "WARNING: no hostname entries parsed from {} "
            "(file size {} bytes). Expected a hostname column, "
            "one value per line.".format(path, size)
        )
    else:
        print(
            "  Loaded hostname list from {} (delimiter {!r}): "
            "{} hostname(s)".format(path, delimiter, len(hostnames))
        )
    return {
        "path": path,
        "delimiter": delimiter,
        "hostnames": hostnames,
    }


def _workload_full_keys(workload):
    """Lowercased full hostname and name, when those fields are set."""
    keys = []
    for field in ("hostname", "name"):
        key = (workload.get(field) or "").strip().lower()
        if key and key not in keys:
            keys.append(key)
    return keys


def _unique_workloads(candidates):
    hits = []
    seen = set()
    for workload in candidates or []:
        href = (workload.get("href") or "").strip()
        if not href or href in seen:
            continue
        seen.add(href)
        hits.append(workload)
    return hits


def match_managed_workloads(query_hostnames, workloads):
    """Match hostname-list entries to managed workloads.

    A query that contains a dot is matched to the full hostname or the full
    name first. When that misses, and for a query with no dot, the match is
    the text before the first '.', lowercased, against the workload hostname
    or name.

    Returns ``(matched_rows, unmatched, multi_match)``. Each matched row
    uses the PCE ``hostname``, ``href``, and current ``enforcement_mode``.
    ``unmatched`` keeps the original query strings. ``multi_match`` lists
    queries that hit more than one managed workload.
    """
    by_short = {}
    by_full = {}
    for workload in workloads:
        if not isinstance(workload, dict) or workload.get("deleted"):
            continue
        if not is_managed_workload(workload):
            continue
        href = (workload.get("href") or "").strip()
        if not href:
            continue
        for key in _workload_short_keys(workload):
            by_short.setdefault(key, []).append(workload)
        for key in _workload_full_keys(workload):
            by_full.setdefault(key, []).append(workload)

    matched_rows = []
    unmatched = []
    multi_match = []
    seen_hrefs = set()
    for query in query_hostnames:
        query_text = (query or "").strip()
        hits = []
        if "." in query_text:
            hits = _unique_workloads(by_full.get(query_text.lower()))
        if not hits:
            hits = _unique_workloads(by_short.get(_short_name_key(query)))
        if not hits:
            unmatched.append(query)
            continue
        if len(hits) > 1:
            multi_match.append((query, len(hits)))
        for workload in hits:
            href = (workload.get("href") or "").strip()
            if href in seen_hrefs:
                continue
            seen_hrefs.add(href)
            matched_rows.append(
                {
                    "hostname": text(workload.get("hostname")),
                    "href": href,
                    "query": query,
                    "enforcement_mode": text(
                        workload.get("enforcement_mode")
                    ).strip(),
                }
            )
    return matched_rows, unmatched, multi_match


def split_by_idle(matched):
    """Split prepared rows into idle and every other enforcement mode."""
    idle_rows = []
    not_idle_rows = []
    for row in matched or []:
        mode = (row.get("enforcement_mode") or "").strip().lower()
        if mode == "idle":
            idle_rows.append(row)
        else:
            not_idle_rows.append(row)
    return idle_rows, not_idle_rows


def enforcement_state_counts(rows):
    """Count matched rows by the enforcement mode stored on each row."""
    counts = {}
    for row in rows or []:
        mode = (row.get("enforcement_mode") or "").strip() or "(blank)"
        counts[mode] = counts.get(mode, 0) + 1
    return counts


def print_enforcement_state_summary(rows):
    """Print how many matched workloads are in each enforcement mode."""
    counts = enforcement_state_counts(rows)
    print("    enforcement state :")
    if not counts:
        print("      (no matched workloads)")
        return
    for mode in sorted(counts, key=lambda item: item.lower()):
        print("      {:<18} {}".format(mode, counts[mode]))
    not_idle = sum(
        count for mode, count in counts.items() if mode.lower() != "idle"
    )
    print("    not idle          : {}".format(not_idle))


def _ven_href(workload):
    ven = workload.get("ven") if isinstance(workload.get("ven"), dict) else {}
    return text(ven.get("href"))


def _workload_short_keys(workload):
    keys = []
    for field in ("hostname", "name"):
        key = _short_name_key(workload.get(field))
        if key and key not in keys:
            keys.append(key)
    return keys


def index_workloads_by_short_name(workloads):
    """Map short hostname/name keys to non-deleted workloads.

    The key is the text before the first '.', lowercased. A workload is
    indexed under both its hostname and its name when those short keys differ.
    """
    by_key = {}
    for workload in workloads or []:
        if not isinstance(workload, dict) or workload.get("deleted"):
            continue
        href = (workload.get("href") or "").strip()
        if not href:
            continue
        for key in _workload_short_keys(workload):
            bucket = by_key.setdefault(key, [])
            if all((item.get("href") or "").strip() != href for item in bucket):
                bucket.append(workload)
    return by_key


def present_on_pce_status(managed_count, unmanaged_count):
    """Status sentence for one hostname check."""
    if managed_count > 0 and unmanaged_count > 0:
        return "FOUND - Managed Workload Match and Unmanaged Workload Match"
    if managed_count > 0:
        return "FOUND - Managed Workload Match only"
    if unmanaged_count > 0:
        return (
            "NOT FOUND - Managed Workload Not Present and "
            "Unmanaged Workload Match"
        )
    return (
        "NOT FOUND - Managed Workload Not Present and Unmanaged Not Present"
    )


def check_workloads_present(query_hostnames, workloads, pce_ui_url):
    """One result row per input hostname.

    Matching uses the short name (text before the first '.') against the
    workload hostname or name. Managed and unmanaged hits are counted
    separately. ``href``, ``name``, ``pce_url``, and ``ven_href`` come from
    the first managed match, or the first unmanaged match when no managed
    workload matches.
    """
    by_key = index_workloads_by_short_name(workloads)
    rows = []
    for query in query_hostnames:
        key = _short_name_key(query)
        hits = []
        seen = set()
        for workload in by_key.get(key) or []:
            href = (workload.get("href") or "").strip()
            if not href or href in seen:
                continue
            seen.add(href)
            hits.append(workload)
        hits.sort(key=lambda workload: (workload.get("href") or ""))
        managed = [workload for workload in hits if is_managed_workload(workload)]
        unmanaged = [
            workload for workload in hits if not is_managed_workload(workload)
        ]
        primary = managed[0] if managed else (unmanaged[0] if unmanaged else None)
        first_managed = managed[0] if managed else None
        first_unmanaged = unmanaged[0] if unmanaged else None
        href = (primary.get("href") or "").strip() if primary else ""
        rows.append(
            {
                "hostname": query,
                "name": text(primary.get("name")) if primary else "",
                "href": href,
                "pce_url": workload_ui_url(href, pce_ui_url),
                "ven_href": _ven_href(primary) if primary else "",
                "managed_workload_check": "yes" if managed else "no",
                "managed_workload_count": str(len(managed)),
                "managed_workload_found": "FOUND" if managed else "NOT FOUND",
                "first_managed_workload_href": (
                    (first_managed.get("href") or "").strip() if first_managed else ""
                ),
                "unmanaged_workload_check": "yes" if unmanaged else "no",
                "unmanaged_workload_count": str(len(unmanaged)),
                "first_unmanaged_workload_href": (
                    (first_unmanaged.get("href") or "").strip()
                    if first_unmanaged
                    else ""
                ),
                "present_on_pce": present_on_pce_status(len(managed), len(unmanaged)),
            }
        )
    return rows


def write_helper_csv(path, fieldnames, rows):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: row.get(key, "") for key in fieldnames})


def write_unmatched_hostnames(path, hostnames):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["hostname"])
        for name in hostnames:
            writer.writerow([name])


def print_prepare_match_summary(label, source_path, matched, unmatched, multi_match):
    print("  {}:".format(label))
    print("    source            : {}".format(source_path))
    print("    matched (managed) : {}".format(len(matched)))
    print("    unmatched         : {}".format(len(unmatched)))
    for query, count in multi_match:
        print(
            "    WARNING: {!r} matched {} managed workloads".format(
                query, count
            )
        )
    empty_hostname = sum(
        1 for row in matched if not (row.get("hostname") or "").strip()
    )
    if empty_hostname:
        print(
            "    WARNING: {} matched workload(s) have an empty PCE hostname".format(
                empty_hostname
            )
        )


def parse_online_flag(value):
    raw = (value or "").strip().lower()
    if raw in ("true", "1", "yes"):
        return True
    if raw in ("false", "0", "no"):
        return False
    raise argparse.ArgumentTypeError(
        "invalid --online {!r}; expected true or false".format(value)
    )


def parse_label_arg(value):
    """Accept a label name, or optional ``KEY=NAME`` to disambiguate."""
    raw = (value or "").strip()
    if not raw:
        raise argparse.ArgumentTypeError("label name is empty")
    if "=" in raw:
        key, name = raw.split("=", 1)
        key = key.strip()
        name = name.strip()
        if key and name:
            return (key, name)
        raise argparse.ArgumentTypeError(
            "invalid label {!r}; expected NAME or KEY=NAME".format(value)
        )
    return (None, raw)


def parse_utc_when(value, end_of_day=False, flag="date"):
    raw = (value or "").strip()
    try:
        if len(raw) == 10 and raw[4] == "-" and raw[7] == "-":
            parsed = datetime.strptime(raw, "%Y-%m-%d")
            if end_of_day:
                parsed = parsed.replace(hour=23, minute=59, second=59)
        else:
            iso = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
            parsed = datetime.fromisoformat(iso)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "invalid {} {!r}; expected YYYY-MM-DD or ISO-8601".format(flag, value)
        )
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).replace(microsecond=0)


def parse_created_after(value):
    return parse_utc_when(value, end_of_day=False, flag="--created-after").replace(
        hour=0, minute=0, second=0, microsecond=0
    )


def parse_heartbeat_gte(value):
    return parse_utc_when(value, end_of_day=False, flag="--last-heartbeat-after")


def parse_heartbeat_lte(value):
    return parse_utc_when(value, end_of_day=True, flag="--last-heartbeat-before")


def to_pce_iso(value):
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _label_name_matches(label, name, ignore_case=False):
    value = label.get("value")
    display = label.get("name")
    if ignore_case:
        name = name.lower()
        value = (value or "").lower() if value is not None else ""
        display = (display or "").lower() if isinstance(display, str) else ""
        return value == name or display == name
    return value == name or (
        isinstance(display, str) and display == name
    )


def find_labels_by_name(labels, name, key=None):
    """Return catalog entries whose value/name matches ``name``."""
    matches = []
    for label in labels or []:
        if not isinstance(label, dict):
            continue
        if key and (label.get("key") or "") != key:
            continue
        if _label_name_matches(label, name, ignore_case=False):
            matches.append(label)
    if matches:
        return matches
    for label in labels or []:
        if not isinstance(label, dict):
            continue
        if key and (label.get("key") or "") != key:
            continue
        if _label_name_matches(label, name, ignore_case=True):
            matches.append(label)
    return matches


def resolve_label_hrefs(labels, specs):
    """Look up ``[(key_or_None, name), ...]`` in the labels export.

    Returns ``[(key, value, href), ...]``. Raises ``SystemExit`` if a name
    is missing. Duplicate names on different keys are all included (OR).
    """
    resolved = []
    missing = []
    seen_hrefs = set()
    for key, name in specs:
        shown = "{}={}".format(key, name) if key else name
        matches = find_labels_by_name(labels, name, key=key)
        if not matches:
            missing.append(shown)
            continue
        if len(matches) > 1 and not key:
            print(
                "  Label {!r} matches {} catalog entries; using all (OR)".format(
                    name, len(matches)
                )
            )
        for label in matches:
            href = label.get("href")
            if not href or href in seen_hrefs:
                continue
            seen_hrefs.add(href)
            resolved.append(
                (
                    label.get("key") or key or "",
                    label.get("value") if label.get("value") is not None else name,
                    href,
                )
            )
    if missing:
        raise SystemExit(
            "Label(s) not found in the labels export: {}".format(
                ", ".join(missing)
            )
        )
    return resolved


def build_workloads_query(args, label_hrefs=None):
    """Query string for GET /workloads (leading ``?``), or empty."""
    parts = []
    if args.managed_only:
        parts.append("managed=true")
    name = (args.name or "").strip()
    if name:
        parts.append("name={}".format(quote(name, safe="")))
    if args.online is True:
        parts.append("online=true")
    elif args.online is False:
        parts.append("online=false")
    ven_types = list(args.ven_type or [])
    if len(ven_types) == 1:
        parts.append("ven.ven_type={}".format(quote(ven_types[0], safe="")))
    modes = list(args.enforcement_mode or [])
    if len(modes) == 1:
        parts.append("enforcement_mode={}".format(quote(modes[0], safe="")))
    elif len(modes) > 1:
        parts.append(
            "enforcement_modes={}".format(quote(json.dumps(modes), safe=""))
        )
    if label_hrefs:
        encoded = json.dumps([[href] for href in label_hrefs])
        parts.append("labels={}".format(quote(encoded, safe="")))
    if args.last_heartbeat_after is not None:
        parts.append(
            "last_heartbeat_on[gte]={}".format(
                quote(to_pce_iso(args.last_heartbeat_after), safe="")
            )
        )
    if args.last_heartbeat_before is not None:
        parts.append(
            "last_heartbeat_on[lte]={}".format(
                quote(to_pce_iso(args.last_heartbeat_before), safe="")
            )
        )
    if not parts:
        return ""
    return "?" + "&".join(parts)


def workload_ven_type(workload):
    ven = workload.get("ven") if isinstance(workload.get("ven"), dict) else {}
    return (ven.get("ven_type") or "").strip().lower()


def workload_last_heartbeat(workload):
    agent = workload.get("agent") if isinstance(workload.get("agent"), dict) else {}
    status = agent.get("status") if isinstance(agent.get("status"), dict) else {}
    return parse_iso_datetime(status.get("last_heartbeat_on"))


def workload_matches(workload, args, label_pairs, label_index):
    """Return True if ``workload`` passes the CLI filters (OR on labels)."""
    if args.managed_only and not workload.get("managed"):
        return False
    name_filter = (args.name or "").strip()
    if name_filter:
        name = (workload.get("name") or "")
        if name_filter.lower() not in name.lower():
            return False
    if args.online is not None:
        if bool(workload.get("online")) != bool(args.online):
            return False
    ven_types = [item.lower() for item in (args.ven_type or [])]
    if ven_types and workload_ven_type(workload) not in ven_types:
        return False
    modes = [item.lower() for item in (args.enforcement_mode or [])]
    if modes and (workload.get("enforcement_mode") or "").lower() not in modes:
        return False
    if args.created_after is not None:
        created = parse_iso_datetime(workload.get("created_at"))
        if created is None or created < args.created_after:
            return False
    heartbeat = workload_last_heartbeat(workload)
    if args.last_heartbeat_after is not None:
        if heartbeat is None or heartbeat < args.last_heartbeat_after:
            return False
    if args.last_heartbeat_before is not None:
        if heartbeat is None or heartbeat > args.last_heartbeat_before:
            return False
    if label_pairs:
        have = set(resolved_label_pairs(workload, label_index))
        if not any(pair in have for pair in label_pairs):
            return False
    return True


def print_filters(args, label_pairs):
    print("Filters:")
    print("  managed-only     : {}".format(bool(args.managed_only)))
    print("  name             : {}".format((args.name or "").strip() or "(any)"))
    if args.online is None:
        print("  online           : (any)")
    else:
        print("  online           : {}".format("true" if args.online else "false"))
    print(
        "  ven-type         : {}".format(
            ", ".join(args.ven_type) if args.ven_type else "(any)"
        )
    )
    print(
        "  enforcement-mode : {}".format(
            ", ".join(args.enforcement_mode) if args.enforcement_mode else "(any)"
        )
    )
    if label_pairs:
        shown = []
        for key, name in label_pairs:
            shown.append("{}={}".format(key, name) if key else name)
        print("  labels (OR)      : {}".format(", ".join(shown)))
    else:
        print("  labels (OR)      : (any)")
    if args.created_after is not None:
        print(
            "  created-after    : {} (UTC)".format(
                args.created_after.strftime("%Y-%m-%d")
            )
        )
    else:
        print("  created-after    : (any)")
    if args.last_heartbeat_after is not None:
        print("  heartbeat [gte]  : {}".format(to_pce_iso(args.last_heartbeat_after)))
    else:
        print("  heartbeat [gte]  : (any)")
    if args.last_heartbeat_before is not None:
        print("  heartbeat [lte]  : {}".format(to_pce_iso(args.last_heartbeat_before)))
    else:
        print("  heartbeat [lte]  : (any)")
    if args.include_list:
        print("  include-list     : {}".format(args.include_list))
    else:
        print("  include-list     : (none)")
    if args.prepare_idle_compat_input:
        print(
            "  idle-compat in   : {}".format(args.prepare_idle_compat_input)
        )
    else:
        print("  idle-compat in   : (none)")
    if args.prepare_enforcement_input:
        print(
            "  enforcement in   : {}".format(args.prepare_enforcement_input)
        )
        print(
            "  desired mode     : {}".format(
                args.desired_enforcement_mode or "(missing)"
            )
        )
    else:
        print("  enforcement in   : (none)")
    if args.prepare_suspend_input:
        print("  suspend in       : {}".format(args.prepare_suspend_input))
    else:
        print("  suspend in       : (none)")
    if args.prepare_clear_suspension_input:
        print(
            "  clear suspend in : {}".format(args.prepare_clear_suspension_input)
        )
    else:
        print("  clear suspend in : (none)")
    if args.check_workload_present:
        print("  present check    : {}".format(args.check_workload_present))
    else:
        print("  present check    : (none)")
    print("  PCE UI URL       : {}".format(args.pce_ui_url or "(none)"))


def reuse_glob(basename):
    """``workloads.json`` -> ``workloads_*.json`` (for log messages)."""
    stem, ext = os.path.splitext(basename)
    return "{}_*{}".format(stem, ext)


def resolve_reuse_path(flag_value, basename):
    """Resolve ``--reuse-workloads`` / ``--reuse-labels`` to a file.

    An explicit path is honored as-is. The bare form (``flag_value is True``)
    picks the newest copy in ``JSON_DIR`` or ``results/shared``. Workload
    files from the Idle VEN report are the same collection.
    """
    if flag_value is True:
        path = find_latest_collection(JSON_DIR, basename)
        if path is None:
            raise FileNotFoundError(os.path.join(JSON_DIR, basename))
    else:
        path = os.path.abspath(flag_value)
    if not os.path.isfile(path):
        raise FileNotFoundError(path)
    return path


def labels_by_href(labels):
    mapping = {}
    for label in labels:
        if not isinstance(label, dict):
            continue
        href = label.get("href")
        if href:
            mapping[href] = label
    return mapping


def resolved_label_pairs(workload, label_index):
    """Return ``[(key, value), ...]`` for a workload after href merge."""
    pairs = []
    for label in workload.get("labels") or []:
        if not isinstance(label, dict):
            continue
        href = label.get("href") or ""
        catalog = label_index.get(href) or {}
        key = label.get("key") or catalog.get("key") or ""
        value = label.get("value")
        if value is None:
            value = catalog.get("value")
        if not key:
            continue
        pairs.append((key, "" if value is None else str(value)))
    return pairs


def label_keys_in_use(workloads, label_index):
    keys = set()
    for workload in workloads:
        for key, _value in resolved_label_pairs(workload, label_index):
            keys.add(key)
    return sorted(keys)


def interface_strings(workload):
    parts = []
    for iface in workload.get("interfaces") or []:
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


def default_gw_iface(workload):
    for iface in workload.get("interfaces") or []:
        if not isinstance(iface, dict):
            continue
        gw = iface.get("default_gateway_address")
        if gw:
            return iface
    return None


def iface_netmask(iface):
    """Dotted IPv4 mask (or IPv6 mask string). ``NA`` if cidr is missing."""
    if not iface:
        return "NA"
    address = iface.get("address")
    cidr = iface.get("cidr_block")
    if not address or cidr in (None, ""):
        return "NA"
    try:
        network = ipaddress.ip_network("{}/{}".format(address, cidr), strict=False)
    except ValueError:
        return "NA"
    return str(network.netmask)


def iface_network_cidr(iface):
    """CIDR of the interface with the default gateway, or ``NA``."""
    if not iface:
        return "NA"
    address = iface.get("address")
    cidr = iface.get("cidr_block")
    if not address or cidr in (None, ""):
        return "NA"
    try:
        network = ipaddress.ip_network("{}/{}".format(address, cidr), strict=False)
    except ValueError:
        return "NA"
    return str(network)


def agent_health_cell(status):
    health = (status or {}).get("agent_health")
    if not health:
        return "NA"
    parts = []
    for item in health:
        if not isinstance(item, dict):
            continue
        kind = item.get("type") or ""
        severity = item.get("severity") or ""
        parts.append("{} ({})".format(kind, severity))
    return "; ".join(parts) if parts else "NA"


def ransomware_cells(workload):
    summary = workload.get("risk_summary") or {}
    ransomware = summary.get("ransomware") if isinstance(summary, dict) else None
    if not isinstance(ransomware, dict):
        return "", ""
    exposure = text(ransomware.get("workload_exposure_severity"))
    percent = ransomware.get("ransomware_protection_percent")
    coverage = ""
    if percent is not None:
        try:
            coverage = "{:f}%".format(float(percent))
        except (TypeError, ValueError):
            coverage = ""
    return exposure, coverage


def build_csv_headers(label_keys, label_prefix):
    labels = [
        ("label:" + key if label_prefix else key) for key in label_keys
    ]
    return HEADERS_BEFORE_LABELS + labels + HEADERS_AFTER_LABELS


def build_row(workload, label_index, label_keys, label_prefix, pce_hostname):
    agent = workload.get("agent") if isinstance(workload.get("agent"), dict) else {}
    agent_href = agent.get("href") or ""
    status = agent.get("status") if isinstance(agent.get("status"), dict) else {}
    ven = workload.get("ven") if isinstance(workload.get("ven"), dict) else {}
    gw_iface = default_gw_iface(workload)
    managed = bool(agent_href or (ven.get("href") or ""))

    row = {header: "" for header in HEADERS_BEFORE_LABELS + HEADERS_AFTER_LABELS}

    row["hostname"] = text(workload.get("hostname"))
    row["name"] = text(workload.get("name"))
    row["interfaces"] = interface_strings(workload)
    row["public_ip"] = text(workload.get("public_ip"))
    row["distinguished_name"] = text(workload.get("distinguished_name"))
    if gw_iface:
        row["ip_with_default_gw"] = text(gw_iface.get("address"))
        row["netmask_of_ip_with_def_gw"] = iface_netmask(gw_iface)
        row["default_gw"] = text(gw_iface.get("default_gateway_address"))
        row["default_gw_network"] = iface_network_cidr(gw_iface)
    else:
        row["ip_with_default_gw"] = "NA"
        row["netmask_of_ip_with_def_gw"] = "NA"
        row["default_gw"] = "NA"
        row["default_gw_network"] = "NA"
    row["href"] = text(workload.get("href"))
    row["description"] = text(workload.get("description"))
    row["enforcement"] = get_mode(workload)
    row["online"] = "true" if workload.get("online") else "false"
    row["os_id"] = text(workload.get("os_id"))
    row["os_detail"] = text(workload.get("os_detail"))
    row["service_provider"] = text(workload.get("service_provider"))
    row["data_center"] = text(workload.get("data_center"))
    row["data_center_zone"] = text(workload.get("data_center_zone"))
    row["created_at"] = text(workload.get("created_at"))
    row["visibility"] = get_visibility_level(workload)
    row["spn"] = text(workload.get("service_principal_name"))
    row["managed"] = "true" if managed else "false"
    row["external_data_set"] = text(workload.get("external_data_set"))
    row["external_data_reference"] = text(workload.get("external_data_reference"))

    exposure, coverage = ransomware_cells(workload)
    row["ransomware_exposure"] = exposure
    row["protection_coverage_score"] = coverage

    if managed and agent_href:
        row["security_policy_sync_state"] = text(status.get("security_policy_sync_state"))
        row["security_policy_applied_at"] = text(status.get("security_policy_applied_at"))
        row["security_policy_received_at"] = text(status.get("security_policy_received_at"))
        row["security_policy_refresh_at"] = text(status.get("security_policy_refresh_at"))
        row["agent_version"] = text(status.get("agent_version"))
        row["last_heartbeat_on"] = text(status.get("last_heartbeat_on"))
        hb_hours = hours_since_float(status.get("last_heartbeat_on"))
        hb_cell = format_go_float(hb_hours)
        # workloader compares the formatted string to "-9999" (not -9999.000000)
        if hb_cell == "-9999":
            hb_cell = "NA"
        row["hours_since_last_heartbeat"] = hb_cell
        applied_hours = hours_since_float(status.get("security_policy_applied_at"))
        if applied_hours == -9999.0:
            row["hours_since_last_policy_applied_at"] = "NA"
        else:
            row["hours_since_last_policy_applied_at"] = format_go_float(applied_hours)
        row["agent_id"] = href_id(agent_href)
        active = agent.get("active_pce_fqdn") or ""
        row["active_pce_fqdn"] = active if active else pce_hostname
        row["agent_status"] = text(status.get("status"))
        instance_id = status.get("instance_id")
        row["cloud_instance_id"] = text(instance_id) if instance_id else "NA"
        row["agent_health"] = agent_health_cell(status)
        row["ven_href"] = text(ven.get("href")) if ven.get("href") else ""
    else:
        unmanaged = "unmanaged"
        row["security_policy_sync_state"] = unmanaged
        row["security_policy_applied_at"] = unmanaged
        row["security_policy_received_at"] = unmanaged
        row["security_policy_refresh_at"] = unmanaged
        row["agent_version"] = unmanaged
        row["last_heartbeat_on"] = unmanaged
        row["hours_since_last_heartbeat"] = unmanaged
        row["agent_id"] = unmanaged
        row["active_pce_fqdn"] = unmanaged
        row["agent_status"] = unmanaged
        row["cloud_instance_id"] = unmanaged
        row["agent_health"] = unmanaged
        row["ven_href"] = unmanaged

    if ven.get("href"):
        row["ven_href"] = text(ven.get("href"))

    values_by_key = dict(resolved_label_pairs(workload, label_index))
    for key in label_keys:
        header = "label:" + key if label_prefix else key
        row[header] = values_by_key.get(key, "")

    return row


def fetch_workloads(session_user, session_token, config, timeouts=None, query=""):
    print("Fetching workloads (async)...")
    if query:
        print("  GET query: {}".format(query))
    workloads_json = track_temp_file(
        run_unique_path(JSON_DIR, WORKLOADS_BASENAME)
    )
    timeouts = timeouts or {}
    raw = getAllWorkloadsASyncAPI(
        session_user,
        session_token,
        config["pce_fqdn"],
        config["pce_port"],
        config["api_version"],
        config["org_id"],
        config["api_workloads_url"],
        config["ssl_verify"],
        workloads_json,
        async_timeout=timeouts.get("async_timeout"),
        sync_timeout=timeouts.get("sync_timeout"),
        download_timeout=timeouts.get("download_timeout"),
        query=query or None,
    )
    workloads = parse_async_collection(raw)
    with open(workloads_json, "w", encoding="utf-8") as f:
        json.dump(workloads, f, indent=2)
    publish_shared_json(workloads_json)
    print("  Workloads JSON -> {}".format(workloads_json))
    return workloads


def fetch_labels(session_user, session_token, config, timeouts=None):
    print("Fetching all labels (async)...")
    labels_json = track_temp_file(run_unique_path(JSON_DIR, LABELS_BASENAME))
    timeouts = timeouts or {}
    raw = getAllLabelsASyncAPI(
        session_user,
        session_token,
        config["pce_fqdn"],
        config["pce_port"],
        config["api_version"],
        config["org_id"],
        config["api_labels_url"],
        config["ssl_verify"],
        labels_json,
        async_timeout=timeouts.get("async_timeout"),
        sync_timeout=timeouts.get("sync_timeout"),
        download_timeout=timeouts.get("download_timeout"),
    )
    labels = parse_async_collection(raw)
    with open(labels_json, "w", encoding="utf-8") as f:
        json.dump(labels, f, indent=2)
    publish_shared_json(labels_json)
    print("  Labels JSON -> {}".format(labels_json))
    return labels


def validate_prepare_args(args):
    """Return an error message, or None when the prepare flags are consistent."""
    if args.prepare_enforcement_input and not args.desired_enforcement_mode:
        return (
            "--desired-enforcement-mode is required with "
            "--prepare-enforcement-input (idle, visibility_only, "
            "selective, or full)."
        )
    if args.desired_enforcement_mode and not args.prepare_enforcement_input:
        return (
            "--desired-enforcement-mode requires --prepare-enforcement-input."
        )
    return None


def suspend_input_rows(matched, suspend_action):
    """Copy matched rows and set ``suspend_action`` for the operations CSV."""
    rows = []
    for row in matched or []:
        item = dict(row)
        item["suspend_action"] = suspend_action
        rows.append(item)
    return rows


def write_suspend_prepare_csv(label, source_path, workloads, suspend_action, stem):
    """Match a hostname list and write ``hostname,href,suspend_action``.

    Returns False when the hostname file is empty.
    """
    loaded = load_hostname_column(source_path)
    queries = loaded["hostnames"]
    if not queries:
        print(
            "ERROR: {} has no hostnames: {}".format(label, loaded["path"])
        )
        return False
    matched, unmatched, multi_match = match_managed_workloads(queries, workloads)
    rows = suspend_input_rows(matched, suspend_action)
    print_prepare_match_summary(label, loaded["path"], matched, unmatched, multi_match)
    print("    suspend_action   : {}".format(suspend_action))
    out_path = csv_output_path(stem)
    write_helper_csv(out_path, SUSPEND_INPUT_COLUMNS, rows)
    print("    wrote            : {}".format(out_path))
    if unmatched:
        unmatched_path = csv_output_path("{}_unmatched".format(stem))
        write_unmatched_hostnames(unmatched_path, unmatched)
        print("    unmatched file   : {}".format(unmatched_path))
    return True


def write_prepared_helper_csvs(args, workloads):
    """Write optional helper CSVs for later workload operations.

    Matching uses the full downloaded collection (non-deleted, managed
    only), independent of the wkld-export filters / --limit.
    """
    if args.prepare_idle_compat_input:
        loaded = load_hostname_column(args.prepare_idle_compat_input)
        queries = loaded["hostnames"]
        if not queries:
            print(
                "ERROR: --prepare-idle-compat-input has no hostnames: {}".format(
                    loaded["path"]
                )
            )
            return False
        matched, unmatched, multi_match = match_managed_workloads(
            queries, workloads
        )
        idle_rows, not_idle_rows = split_by_idle(matched)
        print_prepare_match_summary(
            "--prepare-idle-compat-input",
            loaded["path"],
            matched,
            unmatched,
            multi_match,
        )
        print_enforcement_state_summary(matched)
        out_path = csv_output_path("idle_ven_include")
        write_helper_csv(out_path, IDLE_COMPAT_INPUT_COLUMNS, idle_rows)
        print("    wrote idle       : {}".format(out_path))
        if not_idle_rows:
            not_idle_path = csv_output_path("idle_ven_include_not_idle")
            write_helper_csv(not_idle_path, NOT_IDLE_COLUMNS, not_idle_rows)
            print("    not idle file    : {}".format(not_idle_path))
        if unmatched:
            unmatched_path = csv_output_path("idle_ven_include_unmatched")
            write_unmatched_hostnames(unmatched_path, unmatched)
            print("    unmatched file   : {}".format(unmatched_path))

    if args.prepare_enforcement_input:
        loaded = load_hostname_column(args.prepare_enforcement_input)
        queries = loaded["hostnames"]
        if not queries:
            print(
                "ERROR: --prepare-enforcement-input has no hostnames: {}".format(
                    loaded["path"]
                )
            )
            return False
        matched, unmatched, multi_match = match_managed_workloads(
            queries, workloads
        )
        mode = args.desired_enforcement_mode
        for row in matched:
            row["enforcement_mode"] = mode
        print_prepare_match_summary(
            "--prepare-enforcement-input",
            loaded["path"],
            matched,
            unmatched,
            multi_match,
        )
        print("    desired mode     : {}".format(mode))
        out_path = csv_output_path("ven_enforcement_input")
        write_helper_csv(out_path, ENFORCEMENT_INPUT_COLUMNS, matched)
        print("    wrote            : {}".format(out_path))
        if unmatched:
            unmatched_path = csv_output_path("ven_enforcement_input_unmatched")
            write_unmatched_hostnames(unmatched_path, unmatched)
            print("    unmatched file   : {}".format(unmatched_path))

    if args.prepare_suspend_input:
        if not write_suspend_prepare_csv(
            "--prepare-suspend-input",
            args.prepare_suspend_input,
            workloads,
            SUSPEND_ACTION_SUSPEND,
            "ven_suspend_input",
        ):
            return False

    if args.prepare_clear_suspension_input:
        if not write_suspend_prepare_csv(
            "--prepare-clear-suspension-input",
            args.prepare_clear_suspension_input,
            workloads,
            SUSPEND_ACTION_ACTIVE,
            "ven_clear_suspension_input",
        ):
            return False

    if args.check_workload_present:
        loaded = load_hostname_column(args.check_workload_present)
        queries = loaded["hostnames"]
        if not queries:
            print(
                "ERROR: --check-workload-present has no hostnames: {}".format(
                    loaded["path"]
                )
            )
            return False
        rows = check_workloads_present(queries, workloads, args.pce_ui_url)
        found = sum(
            1 for row in rows if row["present_on_pce"].startswith("FOUND")
        )
        print("  --check-workload-present:")
        print("    source            : {}".format(loaded["path"]))
        print("    hostnames         : {}".format(len(rows)))
        print("    found             : {}".format(found))
        print("    not found         : {}".format(len(rows) - found))
        out_path = csv_output_path("workload_present_on_pce")
        write_helper_csv(out_path, PRESENCE_COLUMNS, rows)
        print("    wrote            : {}".format(out_path))
    return True


def main(argv=None):
    args = parse_args(argv)
    try:
        return run_export(args)
    finally:
        cleanup_tracked_temp_files(args.cleanup_temp)


def run_export(args):
    global RESULT_FILENAME_PREPEND
    raw_prepend = args.result_filename_prepend or ""
    RESULT_FILENAME_PREPEND = sanitize_result_filename_prepend(raw_prepend)
    timeouts = {
        "async_timeout": args.async_timeout,
        "sync_timeout": args.sync_timeout,
        "download_timeout": args.download_timeout,
    }

    print("=" * 72)
    print("Workload Export (workloader wkld-export compatible)")
    print("=" * 72)
    print(
        "Timeouts: sync={}s  async={}s  download={}s (0 = no limit)".format(
            args.sync_timeout, args.async_timeout, args.download_timeout
        )
    )
    if raw_prepend.strip() and not RESULT_FILENAME_PREPEND:
        print(
            "NOTE: --result-filename-prepend {!r} has no letters or digits; "
            "CSV names are unchanged.".format(raw_prepend.strip())
        )
    elif RESULT_FILENAME_PREPEND:
        shown = raw_prepend.strip()
        if shown != RESULT_FILENAME_PREPEND:
            print(
                "Result filename prepend: {} (from {!r})".format(
                    RESULT_FILENAME_PREPEND, shown
                )
            )
        else:
            print("Result filename prepend: {}".format(RESULT_FILENAME_PREPEND))
    if (
        args.last_heartbeat_after is not None
        and args.last_heartbeat_before is not None
        and args.last_heartbeat_after > args.last_heartbeat_before
    ):
        print(
            "ERROR: --last-heartbeat-after {} is after --last-heartbeat-before {}".format(
                to_pce_iso(args.last_heartbeat_after),
                to_pce_iso(args.last_heartbeat_before),
            )
        )
        return 1

    prepare_error = validate_prepare_args(args)
    if prepare_error:
        print("ERROR: {}".format(prepare_error))
        return 1

    progress = RunProgress(["sign in", "labels", "workloads", "filter"])
    label_pairs = list(args.label or [])
    print_filters(args, label_pairs)
    print_last_collection(
        JSON_DIR,
        WORKLOADS_BASENAME,
        "workloads",
        "--reuse-workloads",
        reusing=args.reuse_workloads is not None,
    )
    print_last_collection(
        JSON_DIR,
        LABELS_BASENAME,
        "labels",
        "--reuse-labels",
        reusing=args.reuse_labels is not None,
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

    try:
        if args.reuse_labels is not None:
            path = resolve_reuse_path(args.reuse_labels, LABELS_BASENAME)
            print("Reusing labels from {}".format(path))
            if args.reuse_labels is True:
                print("  (newest {} in {} or results/shared)".format(
                    reuse_glob(LABELS_BASENAME), JSON_DIR
                ))
            labels = load_json_collection(path)
        else:
            labels = fetch_labels(session_user, session_token, config, timeouts)
        progress.complete("labels")

        label_hrefs = []
        match_pairs = []
        if label_pairs:
            resolved = resolve_label_hrefs(labels, label_pairs)
            label_hrefs = [href for _key, _value, href in resolved]
            match_pairs = [(key, value) for key, value, _href in resolved]
            for key, value, href in resolved:
                print("  Resolved label {}={} -> {}".format(key, value, href))

        query = build_workloads_query(args, label_hrefs)

        if args.reuse_workloads is not None:
            path = resolve_reuse_path(args.reuse_workloads, WORKLOADS_BASENAME)
            print("Reusing workloads from {}".format(path))
            if args.reuse_workloads is True:
                print("  (newest {} in {} or results/shared)".format(
                    reuse_glob(WORKLOADS_BASENAME), JSON_DIR
                ))
            print("  (PCE query not sent; filters applied locally)")
            workloads = load_json_collection(path)
        else:
            workloads = fetch_workloads(
                session_user, session_token, config, timeouts, query=query
            )
    except FileNotFoundError as e:
        print("ERROR: reuse file not found: {}".format(e))
        print("       Run once without --reuse-* to download the collections.")
        return 1
    except requests.exceptions.HTTPError as e:
        print("ERROR: could not load collection: {}".format(e))
        status = getattr(getattr(e, "response", None), "status_code", None)
        if status == 429:
            print(
                "       PCE rate-limited this run (HTTP 429) after automatic "
                "retries. Wait a minute and run again."
            )
        return 1
    except (ValueError, RuntimeError, OSError) as e:
        print("ERROR: could not load collection: {}".format(e))
        return 1
    progress.complete("workloads")

    label_index = labels_by_href(labels)
    print("  Workloads: {}".format(len(workloads)))
    print("  Labels:    {}".format(len(labels)))

    if not write_prepared_helper_csvs(args, workloads):
        return 1

    active = [wl for wl in workloads if not wl.get("deleted")]
    skipped_deleted = len(workloads) - len(active)
    before_filters = len(active)
    active = [
        wl
        for wl in active
        if workload_matches(wl, args, match_pairs, label_index)
    ]
    dropped_filters = before_filters - len(active)
    print(
        "  After filters: {}  (skipped {} deleted, dropped {} by filters)".format(
            len(active), skipped_deleted, dropped_filters
        )
    )
    if args.include_list:
        include = load_include_list(args.include_list)
        before_include = len(active)
        active = [wl for wl in active if workload_on_include_list(wl, include)]
        skipped_include = before_include - len(active)
        print(
            "  --include-list: {} matched (kept)  [{} row(s) in {}]".format(
                len(active), include["entries"], include["path"]
            )
        )
        if skipped_include:
            print(
                "      skipped: {} not in include list".format(skipped_include)
            )
    if args.limit is not None and args.limit > 0:
        active = active[: args.limit]

    # Label-key set from the exported rows so unused keys drop out of a
    # filtered report.
    label_keys = label_keys_in_use(active, label_index)
    label_prefix = any(key in RESERVED_HEADER_ALIASES for key in label_keys)
    if label_prefix:
        print(
            "  Label key collides with a wkld-export header; "
            "prefixing label columns with 'label:'"
        )
    print("  Label keys: {}".format(", ".join(label_keys) if label_keys else "(none)"))

    headers = build_csv_headers(label_keys, label_prefix)
    pce_hostname = pce_host(config.get("pce_fqdn"))
    csv_path = csv_output_path("workloader-wkld-export")

    print("Writing {} ...".format(csv_path))
    exported_total = len(active)
    progress.add(max(exported_total, 1), "export")
    progress.complete("filter")
    progress_step = (
        1 if exported_total <= 25 else (10 if exported_total <= 250 else 100)
    )
    if exported_total:
        print(
            "  Exported 0/{} workloads".format(exported_total),
            flush=True,
        )
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=headers, extrasaction="ignore")
        writer.writeheader()
        for index, workload in enumerate(active, start=1):
            row = build_row(
                workload, label_index, label_keys, label_prefix, pce_hostname
            )
            writer.writerow({k: row.get(k, "") for k in headers})
            progress.complete("export")
            if index == exported_total or index % progress_step == 0:
                print(
                    "  Exported {}/{} workloads".format(index, exported_total),
                    flush=True,
                )
    if not exported_total:
        progress.complete("export")

    print("-" * 72)
    print("{} workloads exported -> {}".format(len(active), csv_path))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
