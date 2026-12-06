"""Desktop UI to run every read-only reporting driver in ``py_scripts/``.

Each script is a page in the Page menu. Parameters come from that script's
argparse definition (or a note that it takes none). A Saved filters bar on
each page loads and saves the current form under
``results/<script>/filters/``. The Python interpreter path
and shared HTTP timeouts sit above the page menu and apply to every run.
Run starts the driver as a subprocess and streams stdout/stderr into
the log pane, and into a per-run file under
``results/script_runner_ui/logs/<script>_<YYYYMMDD_HHMMSS>_<pid>.log``.
The status line shows the script's overall completion. A script prints
``PROGRESS <done>/<total> <percent>% <action>``. Zero completed actions
is 0%. Every planned action completed is 100%.
Every reporting driver reads PCE credentials from the read-only
``config_readonly/config_readonly.cfg`` account. The Config page creates and
updates that file, and can also save an admin account in
``config_admin/config_admin.cfg``. OP Illumio - Dashboard is the first page.

Schedule keeps jobs inside this window. When a due time is reached
the runner starts that script. The runner must stay open; an RDP
logoff still stops it. Each job can skip, queue, or replace if that
script is already running, and can be killed after a time limit.

Usage::

    python py_scripts/script_runner_ui.py
    python py_scripts/script_runner_ui.py --title "PCE reporting (lab)"
    ./execute/script_runner_ui/script_runner_ui.sh
    execute\\script_runner_ui\\script_runner_ui.bat
"""

import argparse
import hashlib
import importlib.util
import json
import os
import queue
import shutil
import subprocess
import sys
import threading
import uuid
import tkinter as tk
from datetime import datetime, timedelta
from tkinter import filedialog, messagebox, ttk

sys.path.insert(
    0,
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
)

from core_py.ui_field_help import add_field_help
from core_py.functions import (
    ADMIN_CONFIG_FILE,
    CONFIG_FILE,
    DEFAULT_ASYNC_TIMEOUT_SEC,
    DEFAULT_DOWNLOAD_TIMEOUT_SEC,
    DEFAULT_SYNC_TIMEOUT_SEC,
    get_results_dir,
    run_unique_path,
)
from core_py.pce_config_tab import CONFIG_TAB_NAME, DualPceConfigTab
from core_py.script_docs import (
    dashboard_blurb,
    load_ui_settings,
    save_ui_settings,
    show_script_readme,
)
from core_py.ui_settings_tab import SETTINGS_TAB_NAME, UiSettingsTab
from core_py.named_filters import (
    NamedFilterBarMixin,
    spec_has_form_fields,
)
from core_py.run_progress import (
    parse_progress_line,
    running_status_text,
    running_window_title,
)

THIS_FILE = os.path.abspath(__file__)
PROJECT_ROOT = os.path.dirname(os.path.dirname(THIS_FILE))
SCRIPTS_DIR = os.path.join(PROJECT_ROOT, "py_scripts")
EXECUTE_DIR = os.path.join(PROJECT_ROOT, "execute")
_LAST_BROWSE_DIR = None
RESULTS_DIR = get_results_dir(__file__)
LOGS_DIR = os.path.join(RESULTS_DIR, "logs")
SCHEDULES_DIR = os.path.join(RESULTS_DIR, "schedules")
SCHEDULES_JSON = os.path.join(SCHEDULES_DIR, "schedules.json")
SCHEDULER_TICK_MS = 5000
IF_RUNNING_SKIP = "skip"
IF_RUNNING_QUEUE = "queue"
IF_RUNNING_REPLACE = "replace"
IF_RUNNING_CHOICES = (
    IF_RUNNING_SKIP,
    IF_RUNNING_QUEUE,
    IF_RUNNING_REPLACE,
)
MISFIRE_SKIP = "skip"
MISFIRE_RUN = "run"
UI_BASENAME = os.path.splitext(os.path.basename(THIS_FILE))[0]
DEFAULT_WINDOW_TITLE = "OP Illumio"
DASHBOARD_TAB_NAME = "OP Illumio - Dashboard"
_FIXED_TAB_NAMES = frozenset(
    {DASHBOARD_TAB_NAME, CONFIG_TAB_NAME, SETTINGS_TAB_NAME}
)
SKIP_HELP = frozenset({"-h", "--help"})
HIDDEN_SCRIPTS = frozenset(
    {
        "VEN_Ctl_Status_Report",
        "async_labels",
        "async_vens",
        "async_workloads",
        # Deletes files; kept to the command line so it stays deliberate.
        "cleanup_results",
    }
)
TIMEOUT_DESTS = frozenset(
    {"sync_timeout", "async_timeout", "download_timeout"}
)
# Saved-filter CLI flags (--save-filter / --load-filter) are driven by the
# Saved filters bar, not as extra text fields on the form.
FILTER_CLI_DESTS = frozenset({"save_filter", "load_filter"})
TRAFFIC_NAME_DESTS = frozenset(
    {
        "label_name",
        "src_label_name",
        "dst_label_name",
        "src_exclude_name",
        "dst_exclude_name",
    }
)
TRAFFIC_SIDE_BOTH = "Both source and destination"
TRAFFIC_SIDE_SOURCE = "Source only"
TRAFFIC_SIDE_DEST = "Destination only"
TRAFFIC_SIDE_OR = "Source or destination"
TRAFFIC_SIDE_VALUES = (
    TRAFFIC_SIDE_BOTH,
    TRAFFIC_SIDE_SOURCE,
    TRAFFIC_SIDE_DEST,
    TRAFFIC_SIDE_OR,
)
TRAFFIC_NAME_FLAGS = {
    "traffic_src_include": "--src-label-name",
    "traffic_src_exclude": "--src-exclude-name",
    "traffic_dst_include": "--dst-label-name",
    "traffic_dst_exclude": "--dst-exclude-name",
    "traffic_either_include": "--src-label-name",
    "traffic_either_exclude": "--src-exclude-name",
}
TRAFFIC_OR_FLAGS = {
    "traffic_either_include": ("--src-label-name", "--dst-label-name"),
    "traffic_either_exclude": ("--src-exclude-name", "--dst-exclude-name"),
}
TRAFFIC_SIDE_DESTS = {
    TRAFFIC_SIDE_BOTH: (
        "traffic_src_include",
        "traffic_src_exclude",
        "traffic_dst_include",
        "traffic_dst_exclude",
    ),
    TRAFFIC_SIDE_SOURCE: ("traffic_src_include", "traffic_src_exclude"),
    TRAFFIC_SIDE_DEST: ("traffic_dst_include", "traffic_dst_exclude"),
    TRAFFIC_SIDE_OR: ("traffic_either_include", "traffic_either_exclude"),
}
_TRAFFIC_REPORT_MOD = None
_ENDPOINT_CS_MOD = None
TIMEOUT_UI_FIELDS = (
    ("sync_timeout", "--sync-timeout", "Sync", DEFAULT_SYNC_TIMEOUT_SEC),
    ("async_timeout", "--async-timeout", "Async", DEFAULT_ASYNC_TIMEOUT_SEC),
    (
        "download_timeout",
        "--download-timeout",
        "Download",
        DEFAULT_DOWNLOAD_TIMEOUT_SEC,
    ),
)

# Page chrome. Native notebook tabs are hidden. The Page menu switches
# pages. Dashboard buttons still use tk.Label fills (visible on Darwin).
# Lightest blue is the first dashboard row.
TAB_BLUE_PALETTE = (
    "#d6eaf8",
    "#aed6f1",
    "#85c1e9",
    "#5dade2",
    "#3498db",
    "#2e86c1",
    "#2874a6",
    "#1b4f72",
)
TAB_FG_DARK = "#1a1a1a"
TAB_FG_LIGHT = "#ffffff"
HIDDEN_NOTEBOOK_STYLE = "HiddenTabs.TNotebook"


def _hex_to_rgb(value):
    text = (value or "").lstrip("#")
    return tuple(int(text[i : i + 2], 16) for i in (0, 2, 4))


def _rgb_to_hex(rgb):
    return "#{:02x}{:02x}{:02x}".format(*rgb)


def _blend_hex(start, end, amount):
    src = _hex_to_rgb(start)
    dst = _hex_to_rgb(end)
    return _rgb_to_hex(
        tuple(int(round(src[i] + amount * (dst[i] - src[i]))) for i in range(3))
    )


def tab_blue_shades(count):
    """Return ``count`` blues lightest → darkest, interpolating the palette."""
    if count <= 0:
        return []
    if count == 1:
        return [TAB_BLUE_PALETTE[0]]
    stops = [_hex_to_rgb(color) for color in TAB_BLUE_PALETTE]
    last = len(stops) - 1
    shades = []
    for index in range(count):
        pos = (index * last) / float(count - 1)
        lo = int(pos)
        hi = min(lo + 1, last)
        frac = pos - lo
        rgb = tuple(
            int(round(stops[lo][c] + frac * (stops[hi][c] - stops[lo][c])))
            for c in range(3)
        )
        shades.append(_rgb_to_hex(rgb))
    return shades


def tab_label_fg(bg_hex):
    red, green, blue = _hex_to_rgb(bg_hex)
    luminance = (0.299 * red + 0.587 * green + 0.114 * blue) / 255.0
    return TAB_FG_DARK if luminance > 0.55 else TAB_FG_LIGHT


def tab_hover_bg(bg_hex, fg_hex):
    if fg_hex == TAB_FG_DARK:
        return _blend_hex(bg_hex, "#000000", 0.10)
    return _blend_hex(bg_hex, "#ffffff", 0.14)


def install_hidden_notebook_style(root):
    """Hide native ttk notebook tabs; PageMenu is the visible chrome."""
    style = ttk.Style(root)
    style.layout(HIDDEN_NOTEBOOK_STYLE + ".Tab", [])
    style.configure(HIDDEN_NOTEBOOK_STYLE, tabmargins=0)
    return HIDDEN_NOTEBOOK_STYLE


def default_python_path():
    """Interpreter used to launch drivers. Honors ``PYTHON`` like the .sh/.bat launchers."""
    override = (os.environ.get("PYTHON") or "").strip()
    return override or sys.executable


def resolve_python_path(value):
    """Return an executable path, or ``None`` if it cannot be resolved."""
    raw = (value or "").strip()
    if not raw:
        return None
    if os.path.isfile(raw) and os.access(raw, os.X_OK):
        return os.path.abspath(raw)
    if os.path.isfile(raw):
        return os.path.abspath(raw)
    found = shutil.which(raw)
    if found:
        return found
    return None


def parse_hhmm(value):
    text = (value or "").strip()
    try:
        parsed = datetime.strptime(text, "%H:%M")
    except ValueError:
        raise ValueError("time must be HH:MM (24-hour, e.g. 06:00)")
    return parsed.strftime("%H:%M")


def format_stored_dt(value):
    return value.replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%S")


def parse_stored_dt(value):
    if not value:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None


def manual_run_log_path(basename):
    """Return ``logs/<basename>_<YYYYMMDD_HHMMSS>_<pid>.log`` under RESULTS_DIR.

    Stamp plus this UI process's pid keeps concurrent operator windows from
    writing the same file. ``run_unique_path`` adds ``_2`` if two tabs in
    this window start in the same second. Scheduled jobs keep using
    ``schedules/<id>.log`` and never call this.
    """
    os.makedirs(LOGS_DIR, exist_ok=True)
    token = "{}_{}".format(datetime.now().strftime("%Y%m%d_%H%M%S"), os.getpid())
    return run_unique_path(LOGS_DIR, basename, ".log", token=token)


def append_run_log(path, text):
    """Append ``text`` to ``path`` and flush so a crash still leaves a partial log."""
    if not path:
        return
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
    except OSError:
        pass


def next_occurrence(item, after):
    """First run time strictly after ``after`` for this schedule."""
    freq = item.get("frequency")
    if freq == "daily":
        hh, mm = parse_hhmm(item.get("time") or "00:00").split(":")
        candidate = after.replace(
            hour=int(hh), minute=int(mm), second=0, microsecond=0
        )
        if candidate <= after:
            candidate += timedelta(days=1)
        return candidate
    if freq == "hourly":
        hours = max(1, int(item.get("every_hours") or 1))
        return after.replace(microsecond=0) + timedelta(hours=hours)
    if freq == "minutes":
        minutes = max(1, int(item.get("every_minutes") or 1))
        return after.replace(microsecond=0) + timedelta(minutes=minutes)
    raise ValueError("unsupported frequency {!r}".format(freq))


def normalize_schedule(item):
    item.setdefault("enabled", True)
    item.setdefault("if_running", IF_RUNNING_SKIP)
    if item.get("if_running") not in IF_RUNNING_CHOICES:
        item["if_running"] = IF_RUNNING_SKIP
    item.setdefault("kill_after_min", 0)
    try:
        item["kill_after_min"] = max(0, int(item.get("kill_after_min") or 0))
    except (TypeError, ValueError):
        item["kill_after_min"] = 0
    item.setdefault("misfire", MISFIRE_SKIP)
    if item.get("misfire") not in (MISFIRE_SKIP, MISFIRE_RUN):
        item["misfire"] = MISFIRE_SKIP
    if not item.get("log"):
        item["log"] = os.path.join(
            SCHEDULES_DIR, "{}.log".format(item.get("id") or "schedule")
        )
    if not item.get("next_run"):
        item["next_run"] = format_stored_dt(
            next_occurrence(item, datetime.now())
        )
    return item


def load_schedules():
    if not os.path.isfile(SCHEDULES_JSON):
        return []
    try:
        with open(SCHEDULES_JSON, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return []
    items = data.get("schedules") if isinstance(data, dict) else data
    if not isinstance(items, list):
        return []
    return [normalize_schedule(item) for item in items if isinstance(item, dict)]


def save_schedules(items):
    os.makedirs(SCHEDULES_DIR, exist_ok=True)
    with open(SCHEDULES_JSON, "w", encoding="utf-8") as handle:
        json.dump({"schedules": items}, handle, indent=2)


def upsert_schedule(item):
    items = load_schedules()
    replaced = False
    for index, existing in enumerate(items):
        if existing.get("id") == item.get("id"):
            items[index] = item
            replaced = True
            break
    if not replaced:
        items.append(item)
    save_schedules(items)
    return items


def schedule_when(item):
    freq = item.get("frequency")
    if freq == "daily":
        return "daily at {}".format(item.get("time") or "??:??")
    if freq == "hourly":
        return "every {} hour(s)".format(item.get("every_hours") or "?")
    if freq == "minutes":
        return "every {} minute(s)".format(item.get("every_minutes") or "?")
    return freq or "unknown"


def schedule_summary(item):
    state = "on" if item.get("enabled", True) else "off"
    kill = item.get("kill_after_min") or 0
    kill_txt = "kill {}m".format(kill) if kill else "no kill limit"
    nxt = item.get("next_run") or "-"
    return "[{}] {}  —  {}  —  if running: {}  —  {}  —  next {}".format(
        state,
        item.get("basename") or "?",
        schedule_when(item),
        item.get("if_running") or IF_RUNNING_SKIP,
        kill_txt,
        nxt,
    )


# ---------------------------------------------------------------------------
# Argparse introspection (also used as ``--introspect <script.py>``)
# ---------------------------------------------------------------------------


def _action_type_name(action):
    type_fn = getattr(action, "type", None)
    if type_fn is None or type_fn is argparse.FileType:
        return "str"
    if type_fn is int:
        return "int"
    if type_fn is float:
        return "float"
    name = getattr(type_fn, "__name__", "") or ""
    if name in ("int", "float"):
        return name
    return "str"


def _jsonable_default(value):
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, list):
        out = []
        for item in value:
            if isinstance(item, (bool, int, float, str)) or item is None:
                out.append(item)
            else:
                out.append(str(item))
        return out
    return None


def _field_meta(obj):
    """Return ``(dest, metavar, help_text)`` from an action or spec field dict."""
    if isinstance(obj, dict):
        dest = obj.get("dest") or ""
        metavar = obj.get("metavar") or ""
        help_text = obj.get("help") or ""
    else:
        dest = getattr(obj, "dest", None) or ""
        metavar = getattr(obj, "metavar", None) or ""
        help_text = getattr(obj, "help", None) or ""
        if help_text is argparse.SUPPRESS:
            help_text = ""
    return dest.lower(), (metavar or "").upper(), (help_text or "").lower()


def looks_like_directory(obj):
    """True when an argparse action or spec field is a directory."""
    dest, metavar, _help_text = _field_meta(obj)
    if metavar == "DIR":
        return True
    if dest.endswith("_dir") or "directory" in dest:
        return True
    return False


def looks_like_file_path(obj):
    """True when an argparse action or spec field is clearly a file path."""
    dest, metavar, help_text = _field_meta(obj)
    if metavar in ("FILE", "PATH", "CSV", "JSON"):
        return True
    if "csv" in dest or "file" in dest:
        return True
    if dest.endswith("_list") or dest.endswith("_path"):
        return True
    if ".csv" in help_text or "csv" in help_text:
        return True
    if "file" in help_text or "path to" in help_text or ".json" in help_text:
        return True
    return False


def file_field_kind(obj):
    """Return ``csv``, ``json``, or ``generic`` for browse dialog filters."""
    dest, metavar, help_text = _field_meta(obj)
    has_csv = "csv" in dest or metavar == "CSV" or "csv" in help_text
    has_json = "json" in dest or metavar == "JSON" or "json" in help_text
    if has_csv and not has_json:
        return "csv"
    if has_json and not has_csv:
        return "json"
    return "generic"


def browse_filetypes(obj):
    """``filedialog.askopenfilename`` filetypes for this field."""
    kind = file_field_kind(obj)
    if kind == "csv":
        return [("CSV files", "*.csv"), ("All files", "*.*")]
    if kind == "json":
        return [("JSON files", "*.json"), ("All files", "*.*")]
    types = []
    dest, metavar, help_text = _field_meta(obj)
    blob = " ".join((dest, metavar.lower(), help_text))
    if "csv" in blob:
        types.append(("CSV files", "*.csv"))
    if "json" in blob:
        types.append(("JSON files", "*.json"))
    types.append(("All files", "*.*"))
    return types


def default_browse_dir(script=None):
    """Directory the file picker opens in: last choice, ``execute/``, or home."""
    if _LAST_BROWSE_DIR and os.path.isdir(_LAST_BROWSE_DIR):
        return _LAST_BROWSE_DIR
    basename = None
    if isinstance(script, dict):
        basename = script.get("basename")
    elif script:
        basename = script
    if basename:
        script_dir = os.path.join(EXECUTE_DIR, basename)
        if os.path.isdir(script_dir):
            return script_dir
    if os.path.isdir(EXECUTE_DIR):
        return EXECUTE_DIR
    if os.path.isdir(PROJECT_ROOT):
        return PROJECT_ROOT
    return os.path.expanduser("~")


def parser_to_spec(parser, hide_dests=None):
    groups = []
    hidden = set(hide_dests or ())
    for group in parser._action_groups:
        fields = []
        for action in group._group_actions:
            opts = list(action.option_strings or [])
            if opts and opts[0] in SKIP_HELP:
                continue
            if action.help is argparse.SUPPRESS:
                continue
            if action.dest in hidden:
                continue
            fields.append(
                {
                    "option_strings": opts,
                    "dest": action.dest,
                    "nargs": action.nargs,
                    "const": _jsonable_default(action.const),
                    "default": _jsonable_default(action.default),
                    "type": _action_type_name(action),
                    "choices": list(action.choices) if action.choices else None,
                    "required": bool(action.required),
                    "help": action.help or "",
                    "metavar": action.metavar,
                    "positional": not opts,
                    "store_true": type(action).__name__ == "_StoreTrueAction",
                    "append": type(action).__name__ == "_AppendAction",
                    "is_path": looks_like_file_path(action),
                }
            )
        if fields:
            groups.append(
                {
                    "title": group.title or "options",
                    "description": group.description or "",
                    "fields": fields,
                }
            )
    return {
        "description": parser.description or "",
        "groups": groups,
    }


def introspect_script(path):
    """Import ``path``, capture its ArgumentParser, return a JSON-safe spec."""
    orig = argparse.ArgumentParser.parse_args
    seen = []

    def _return_self(self, args=None, namespace=None):
        seen.append(self)
        return self

    argparse.ArgumentParser.parse_args = _return_self
    try:
        name = "ui_introspect_{}".format(
            os.path.splitext(os.path.basename(path))[0]
        )
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        if not hasattr(module, "parse_args"):
            return {"description": "", "groups": []}
        try:
            parser = module.parse_args()
        except Exception:
            # A driver may post-process the namespace its own parse_args()
            # returns; the patch handed it a parser instead, so fall back to
            # the last parser that was built.
            if not seen:
                raise
            parser = seen[-1]
        if not isinstance(parser, argparse.ArgumentParser):
            return {"description": "", "groups": []}
        hide = None
        basename = os.path.splitext(os.path.basename(path))[0]
        if basename == "async_traffic_report":
            hide = (
                "app",
                "env",
                "loc",
                "label",
                "src_app",
                "src_env",
                "src_loc",
                "src_label",
                "src_exclude_app",
                "src_exclude_env",
                "src_exclude_loc",
                "src_exclude_label",
                "dst_app",
                "dst_env",
                "dst_loc",
                "dst_label",
                "dst_exclude_app",
                "dst_exclude_env",
                "dst_exclude_loc",
                "dst_exclude_label",
                "payload_file_2",
            )
        elif basename == "Workload_Export":
            hide = (
                "prepare_idle_compat_input",
                "prepare_enforcement_input",
                "prepare_suspend_input",
                "prepare_clear_suspension_input",
                "pce_ui_url",
                "check_workload_present",
                "desired_enforcement_mode",
            )
        return parser_to_spec(parser, hide)
    finally:
        argparse.ArgumentParser.parse_args = orig


def script_has_parse_args(path):
    with open(path, "r", encoding="utf-8") as handle:
        return "def parse_args" in handle.read()


def discover_scripts():
    scripts = []
    for name in sorted(os.listdir(SCRIPTS_DIR)):
        if not name.endswith(".py") or name.startswith("_"):
            continue
        basename = name[:-3]
        if basename == UI_BASENAME:
            continue
        path = os.path.join(SCRIPTS_DIR, name)
        scripts.append(
            {
                "basename": basename,
                "path": path,
                "has_parser": script_has_parse_args(path),
            }
        )
    return scripts


def dashboard_script_entries(ui_rows, loaded_basenames):
    """Pages in UI-settings order, using each row's title.

    The dashboard itself is omitted. Hidden scripts are skipped. Config stays
    in its saved position. UI settings is last.
    """
    loaded = set(loaded_basenames or ())
    entries = []
    have_config = False
    for row in sorted(
        ui_rows or [],
        key=lambda item: (item.get("order") or 0, item.get("basename") or ""),
    ):
        basename = row.get("basename") or ""
        if not basename or basename in (DASHBOARD_TAB_NAME, SETTINGS_TAB_NAME):
            continue
        title = (row.get("title") or "").strip() or basename
        if basename == CONFIG_TAB_NAME:
            entries.append(
                {
                    "basename": CONFIG_TAB_NAME,
                    "title": title or CONFIG_TAB_NAME,
                    "blurb": dashboard_blurb(CONFIG_TAB_NAME),
                }
            )
            have_config = True
            continue
        if not row.get("visible") or basename not in loaded:
            continue
        entries.append(
            {
                "basename": basename,
                "title": title,
                "blurb": dashboard_blurb(basename),
            }
        )
    if not have_config:
        entries.append(
            {
                "basename": CONFIG_TAB_NAME,
                "title": CONFIG_TAB_NAME,
                "blurb": dashboard_blurb(CONFIG_TAB_NAME),
            }
        )
    entries.append(
        {
            "basename": SETTINGS_TAB_NAME,
            "title": SETTINGS_TAB_NAME,
            "blurb": dashboard_blurb(SETTINGS_TAB_NAME),
        }
    )
    return entries


# ---------------------------------------------------------------------------
# Command line from form values
# ---------------------------------------------------------------------------


def flag_for(field):
    opts = field.get("option_strings") or []
    longs = [opt for opt in opts if opt.startswith("--")]
    return (longs or opts or [field["dest"]])[0]


def expand_traffic_side(fields_state):
    """Turn the side selector and name boxes into label-name flags.

    Both sides uses the four source and destination boxes. Source only and
    destination only use that side's include and exclude boxes. Source or
    destination uses one include and one exclude on both sides.
    """
    side = TRAFFIC_SIDE_BOTH
    boxes = {}
    rest = []
    for field, state in fields_state:
        dest = field.get("dest")
        if dest == "traffic_side":
            chosen = state.get().strip() if hasattr(state, "get") else ""
            side = chosen or TRAFFIC_SIDE_BOTH
        elif dest in TRAFFIC_NAME_FLAGS and isinstance(state, tuple):
            boxes[dest] = state[1]
        else:
            rest.append((field, state))
    for dest in TRAFFIC_SIDE_DESTS.get(side, TRAFFIC_SIDE_DESTS[TRAFFIC_SIDE_BOTH]):
        widget = boxes.get(dest)
        if widget is None:
            continue
        flags = TRAFFIC_OR_FLAGS.get(dest) or (TRAFFIC_NAME_FLAGS[dest],)
        for flag in flags:
            rest.append(
                (
                    {"option_strings": [flag], "dest": flag, "append": True},
                    ("append", widget),
                )
            )
    return rest


def is_subnet_modifier_field(field):
    dest = field.get("dest") or ""
    return dest.startswith("subnet_modifier_")


def is_subnet_threshold_field(field):
    return (field.get("dest") or "") in ("subnet_gt", "subnet_lte")


def spec_has_named_filters(spec):
    for group in spec.get("groups") or []:
        for field in group.get("fields") or []:
            dest = field.get("dest") or ""
            if dest in ("subnet_gt", "subnet_lte") or dest.startswith(
                "subnet_modifier_"
            ):
                return True
    return False


def endpoint_corporate_subnets_module():
    """Load the Endpoint Corporate Subnets driver (filter + rule helpers)."""
    global _ENDPOINT_CS_MOD
    if _ENDPOINT_CS_MOD is None:
        path = os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "Endpoint_Corporate_Subnets.py",
        )
        spec = importlib.util.spec_from_file_location(
            "endpoint_corporate_subnets_ui", path
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _ENDPOINT_CS_MOD = module
    return _ENDPOINT_CS_MOD


def parse_ui_xy_pair(initial_var, calculated_var, parse_pair):
    """Return ``((X, Y), error)``. Both are ``None`` when the pair is blank."""
    left = initial_var.get().strip() if hasattr(initial_var, "get") else ""
    right = calculated_var.get().strip() if hasattr(calculated_var, "get") else ""
    if not left and not right:
        return None, None
    raw = left if "=" in left and not right else None
    if raw is None:
        if left and not right:
            return None, "fill both sides (X and Y)"
        if right and not left:
            return None, "fill both sides (X and Y)"
        raw = "{}={}".format(left, right)
    try:
        pair = parse_pair(raw)
    except (argparse.ArgumentTypeError, ValueError, TypeError) as exc:
        return None, str(exc)
    return pair, None


def collect_named_filter_values(fields_state, parse_pair):
    """Pull include-list and subnet rules from the Endpoint form."""
    include_list = None
    gt_pair = None
    lte_pair = None
    slots = []
    errors = []
    for field, state in fields_state:
        dest = field.get("dest") or ""
        if dest == "include_list" and hasattr(state, "get"):
            include_list = state.get().strip() or None
            continue
        if not (isinstance(state, tuple) and state[0] == "subnet_modifier"):
            continue
        pair, err = parse_ui_xy_pair(state[1], state[2], parse_pair)
        if err:
            if dest == "subnet_gt":
                label = "If prefix >"
            elif dest == "subnet_lte":
                label = "If prefix <="
            else:
                label = flag_for(field)
            errors.append("{}: {}".format(label, err))
            continue
        if pair is None:
            continue
        if dest == "subnet_gt":
            gt_pair = pair
        elif dest == "subnet_lte":
            lte_pair = pair
        elif dest.startswith("subnet_modifier_"):
            try:
                slot = int(dest.split("_")[-1])
            except ValueError:
                continue
            slots.append((slot, pair[0], pair[1]))
    return include_list, gt_pair, lte_pair, slots, errors


def _set_pair_vars(state, pair):
    if not (isinstance(state, tuple) and state[0] == "subnet_modifier"):
        return
    if pair:
        state[1].set(str(pair[0]))
        state[2].set(str(pair[1]))
    else:
        state[1].set("")
        state[2].set("")


def apply_named_filter_to_fields(fields_state, payload):
    include = (payload.get("include_list") or "") if payload else ""
    gt_pair = payload.get("subnet_gt") if payload else None
    lte_pair = payload.get("subnet_lte") if payload else None
    by_slot = {}
    for item in (payload or {}).get("subnet_modifiers") or []:
        try:
            by_slot[int(item["slot"])] = item
        except (KeyError, TypeError, ValueError):
            continue
    for field, state in fields_state:
        dest = field.get("dest") or ""
        if dest == "include_list" and hasattr(state, "set"):
            state.set(include)
        elif dest == "subnet_gt":
            _set_pair_vars(state, gt_pair)
        elif dest == "subnet_lte":
            _set_pair_vars(state, lte_pair)
        elif dest.startswith("subnet_modifier_"):
            try:
                slot = int(dest.split("_")[-1])
            except ValueError:
                continue
            item = by_slot.get(slot)
            if item:
                state[1].set(str(item.get("initial") or ""))
                state[2].set(str(item.get("calculated") or ""))
            else:
                state[1].set("")
                state[2].set("")


def build_command(python, script_path, fields_state):
    cmd = [python, script_path]
    for field, state in fields_state:
        if field.get("positional"):
            value = state.get().strip() if hasattr(state, "get") else ""
            if value:
                cmd.append(value)
            continue
        flag = flag_for(field)
        if field.get("store_true"):
            if state.get():
                cmd.append(flag)
            continue
        if field.get("nargs") == "?":
            enabled, extra = state
            if not enabled.get():
                continue
            cmd.append(flag)
            extra_val = extra.get().strip()
            if extra_val:
                cmd.append(extra_val)
            continue
        if isinstance(state, tuple) and state[0] == "append":
            text = state[1].get("1.0", "end").strip()
            if not text:
                continue
            for line in text.splitlines():
                line = line.strip()
                if line:
                    cmd.extend([flag, line])
            continue
        if isinstance(state, tuple) and state[0] == "subnet_modifier":
            initial = state[1].get().strip()
            calculated = state[2].get().strip()
            if not initial and not calculated:
                continue
            if calculated and not initial:
                continue
            if initial and not calculated:
                if "=" in initial:
                    cmd.extend([flag, initial])
                continue
            cmd.extend([flag, "{}={}".format(initial, calculated)])
            continue
        value = state.get().strip() if hasattr(state, "get") else ""
        if not value:
            continue
        cmd.extend([flag, value])
    return cmd


# ---------------------------------------------------------------------------
# Tk widgets
# ---------------------------------------------------------------------------


class ScrollForm(ttk.Frame):
    def __init__(self, parent):
        super().__init__(parent)
        # Bound the requested height so a tall form cannot inflate the
        # notebook and starve the shared Output pane below the tabs.
        self.canvas = tk.Canvas(
            self, highlightthickness=0, borderwidth=0, height=120
        )
        self.vsb = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.inner = ttk.Frame(self.canvas)
        self.inner.bind(
            "<Configure>",
            lambda _e: self.canvas.configure(scrollregion=self.canvas.bbox("all")),
        )
        self._win = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.canvas.configure(yscrollcommand=self.vsb.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.vsb.pack(side="right", fill="y")
        self.canvas.bind("<Configure>", self._stretch)
        self.inner.bind("<Enter>", self._bind_wheel)
        self.inner.bind("<Leave>", self._unbind_wheel)

    def _stretch(self, event):
        self.canvas.itemconfigure(self._win, width=event.width)

    def _on_wheel(self, event):
        delta = -1 if event.delta > 0 else 1
        if event.num == 5:
            delta = 1
        elif event.num == 4:
            delta = -1
        self.canvas.yview_scroll(delta, "units")

    def _bind_wheel(self, _event=None):
        self.canvas.bind_all("<MouseWheel>", self._on_wheel)
        self.canvas.bind_all("<Button-4>", self._on_wheel)
        self.canvas.bind_all("<Button-5>", self._on_wheel)

    def _unbind_wheel(self, _event=None):
        self.canvas.unbind_all("<MouseWheel>")
        self.canvas.unbind_all("<Button-4>")
        self.canvas.unbind_all("<Button-5>")


def traffic_report_module():
    """Load the traffic report module once for label-name suggestions."""
    global _TRAFFIC_REPORT_MOD
    if _TRAFFIC_REPORT_MOD is not None:
        return _TRAFFIC_REPORT_MOD
    path = os.path.join(SCRIPTS_DIR, "async_traffic_report.py")
    spec = importlib.util.spec_from_file_location("async_traffic_report_ui", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    _TRAFFIC_REPORT_MOD = module
    return module


def catalog_error_text(exc):
    """Short status text that does not repeat credentials or tokens."""
    text = str(exc).strip() or exc.__class__.__name__
    lowered = text.lower()
    if any(word in lowered for word in ("password", "token", "authorization", "secret")):
        return "Could not load labels from the PCE."
    if len(text) > 180:
        text = text[:177] + "..."
    return text


class LabelNameField:
    """Multi-line name box with a case-sensitive suggestion list."""

    def __init__(
        self,
        parent,
        tab,
        catalog_key="rows",
        empty_message="No matching label, label group, IP list, or workload",
    ):
        self.tab = tab
        self.catalog_key = catalog_key
        self.empty_message = empty_message
        self.frame = ttk.Frame(parent)
        self.frame.columnconfigure(0, weight=1)
        self.text = tk.Text(self.frame, height=4, width=56, wrap="word")
        self.listbox = tk.Listbox(self.frame, height=6, activestyle="dotbox")
        self.text.grid(row=0, column=0, sticky="ew")
        self.listbox.grid(row=1, column=0, sticky="ew", pady=(2, 0))
        self.listbox.grid_remove()
        self._shown = []
        self.text.bind("<KeyRelease>", self._on_key)
        self.text.bind("<Down>", self._on_down)
        self.text.bind("<Return>", self._on_return)
        self.text.bind("<Escape>", self._on_escape)
        self.text.bind("<FocusOut>", self._on_focus_out)
        self.listbox.bind("<Return>", self._on_list_return)
        self.listbox.bind("<Double-Button-1>", self._on_list_return)
        self.listbox.bind("<ButtonRelease-1>", self._on_list_click)
        self.listbox.bind("<Escape>", self._on_escape)
        self.listbox.bind("<FocusOut>", self._on_focus_out)

    def refresh(self, force=False):
        if not force and self.text.focus_get() not in (self.text, self.listbox):
            if not self.listbox.winfo_ismapped():
                return
        line = self.text.index("insert").split(".")[0]
        typed = self.text.get("{}.0".format(line), "{}.end".format(line))
        catalog = getattr(self.tab, "name_catalog", None) or {}
        rows = catalog.get(self.catalog_key) or []
        loading = catalog.get("loading")
        text = typed.strip()
        self.listbox.delete(0, "end")
        self._shown = []
        if not text:
            self._hide()
            return
        module = getattr(self.tab, "_traffic_api", None)
        if module is None:
            try:
                module = traffic_report_module()
            except Exception:
                module = None
        cidr_row = None
        if module is not None and self.catalog_key != "services":
            cidr_row = module.ipv4_choice(text)
        if loading and not rows and not cidr_row:
            self.listbox.insert("end", "Loading names from the PCE...")
            self._show_list(1)
            return
        if self.catalog_key == "services":
            matched = module.filter_service_choices(rows, text) if module and rows else []
        else:
            matched = module.filter_label_choices(rows, text) if module and rows else []
        if cidr_row:
            matched = [cidr_row] + list(matched)
        if module is None and not cidr_row:
            self._hide()
            return
        if not matched:
            self.listbox.insert("end", self.empty_message)
            self._show_list(1)
            return
        for row in matched:
            self.listbox.insert("end", row["label"])
            self._shown.append(row)
        self._show_list(min(6, len(matched)))

    def _show_list(self, height):
        self.listbox.configure(height=height)
        self.listbox.grid()

    def _hide(self):
        self._shown = []
        self.listbox.grid_remove()

    def _on_key(self, event):
        if event.keysym in ("Up", "Down", "Return", "Escape", "Tab", "Shift_L", "Shift_R"):
            return
        self.refresh(force=True)

    def _on_down(self, _event):
        if not self._shown or not self.listbox.winfo_ismapped():
            return
        self.listbox.focus_set()
        self.listbox.selection_clear(0, "end")
        self.listbox.selection_set(0)
        self.listbox.activate(0)
        return "break"

    def _on_return(self, _event):
        if not self._shown or not self.listbox.winfo_ismapped():
            return
        self._accept(0)
        return "break"

    def _on_list_return(self, _event):
        selected = self.listbox.curselection()
        index = selected[0] if selected else 0
        self._accept(index)
        return "break"

    def _on_list_click(self, _event):
        selected = self.listbox.curselection()
        if not selected:
            return
        self._accept(selected[0])

    def _on_escape(self, _event):
        self._hide()
        self.text.focus_set()
        return "break"

    def _on_focus_out(self, _event):
        self.text.after(120, self._hide_if_unfocused)

    def _hide_if_unfocused(self):
        focus = self.text.focus_get()
        if focus not in (self.text, self.listbox):
            self._hide()

    def _accept(self, index):
        if index < 0 or index >= len(self._shown):
            return
        row = self._shown[index]
        line = self.text.index("insert").split(".")[0]
        self.text.delete("{}.0".format(line), "{}.end".format(line))
        self.text.insert("{}.0".format(line), row["insert"])
        self.text.mark_set("insert", "{}.end".format(line))
        self.text.focus_set()
        self._hide()


class PageMenu(ttk.Frame):
    """Dropdown of loaded pages. Replaces the tab strip so the list cannot overflow."""

    def __init__(self, parent, names, on_select):
        super().__init__(parent)
        self._on_select = on_select
        self._names = []
        self._changing = False
        ttk.Label(self, text="Page").pack(side="left", padx=(0, 8))
        self._var = tk.StringVar()
        self._combo = ttk.Combobox(
            self,
            textvariable=self._var,
            state="readonly",
            width=42,
        )
        self._combo.pack(side="left", fill="x", expand=True)
        self._combo.bind("<<ComboboxSelected>>", self._chosen)
        self.set_names(names, selected=0 if names else None)

    def set_names(self, names, selected=None):
        """Replace the menu labels. The first label stays the dashboard."""
        self._names = list(names or [])
        self._combo.configure(values=self._names)
        if selected is not None and self._names:
            self.set_selected(selected)
        elif not self._names:
            self._changing = True
            try:
                self._var.set("")
            finally:
                self._changing = False

    def _chosen(self, _event=None):
        if self._changing:
            return
        try:
            index = int(self._combo.current())
        except (tk.TclError, TypeError, ValueError):
            return
        if index < 0:
            return
        self._on_select(index)

    def set_selected(self, index):
        if not self._names:
            return
        try:
            index = int(index)
        except (TypeError, ValueError):
            return
        if index < 0 or index >= len(self._names):
            return
        self._changing = True
        try:
            self._var.set(self._names[index])
            self._combo.current(index)
        finally:
            self._changing = False


class DashboardTab(ttk.Frame):
    """First page. Lists the pages turned on in UI settings, in that order."""

    is_config_page = True

    def __init__(self, parent, app):
        super().__init__(parent, padding=(12, 10, 12, 12))
        self.app = app
        self._buttons = []
        ttk.Label(self, text=DASHBOARD_TAB_NAME, font=("", 16, "bold")).pack(
            anchor="w", pady=(0, 8)
        )
        self.status_var = tk.StringVar(value="")
        ttk.Label(self, textvariable=self.status_var).pack(anchor="w", pady=(0, 8))

        canvas = tk.Canvas(self, highlightthickness=0, borderwidth=0, height=120)
        scroll = ttk.Scrollbar(self, orient="vertical", command=canvas.yview)
        self.table = ttk.Frame(canvas)
        self.table.bind(
            "<Configure>",
            lambda _event: canvas.configure(scrollregion=canvas.bbox("all")),
        )
        window = canvas.create_window((0, 0), window=self.table, anchor="nw")
        canvas.configure(yscrollcommand=scroll.set)
        canvas.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        canvas.bind(
            "<Configure>",
            lambda event: canvas.itemconfigure(window, width=event.width),
        )
        self.canvas = canvas

    def reload(self):
        for child in self.table.winfo_children():
            child.destroy()
        self._buttons = []
        entries = dashboard_script_entries(
            getattr(self.app, "ui_rows", None),
            self.app.loaded_script_basenames(),
        )
        script_count = sum(
            1
            for entry in entries
            if entry["basename"] not in (CONFIG_TAB_NAME, SETTINGS_TAB_NAME)
        )
        if script_count:
            self.status_var.set(
                "{} script{} loaded, plus Config and UI settings.".format(
                    script_count, "" if script_count == 1 else "s"
                )
            )
        else:
            self.status_var.set("No scripts are turned on. Open UI settings to enable them.")
        shades = tab_blue_shades(len(entries))
        for index, entry in enumerate(entries):
            bg = shades[index]
            fg = tab_label_fg(bg)
            hover = tab_hover_bg(bg, fg)
            row = ttk.Frame(self.table)
            row.pack(fill="x", pady=3)
            button = tk.Label(
                row,
                text=entry["title"],
                bg=bg,
                fg=fg,
                padx=12,
                pady=7,
                bd=1,
                relief="raised",
                cursor="hand2",
                font=("", 10, "bold"),
            )
            button.pack(side="left")
            button.bind(
                "<Button-1>",
                lambda _event, name=entry["basename"]: self.app.select_tab_by_basename(
                    name
                ),
            )
            button.bind("<Enter>", lambda _event, widget=button, color=hover: widget.configure(bg=color))
            button.bind("<Leave>", lambda _event, widget=button, color=bg: widget.configure(bg=color))
            blurb = entry.get("blurb") or ""
            if blurb:
                ttk.Label(row, text=blurb).pack(side="left", padx=(12, 0))
            self._buttons.append(button)


class ScriptTab(NamedFilterBarMixin, ttk.Frame):
    def __init__(self, parent, script, spec):
        super().__init__(parent, padding=8)
        self.script = script
        self.spec = spec or {"description": "", "groups": []}
        self.fields_state = []
        self.name_catalog = None
        self._traffic_api = None
        self._traffic_names_added = False
        self._traffic_side_var = None
        self._traffic_src_rows = []
        self._traffic_dst_rows = []
        self._traffic_payload_text = None
        self._traffic_payload_text_2 = None
        self._init_named_filters()
        self._build()

    def _build(self):
        bar = ttk.Frame(self)
        bar.pack(fill="x", pady=(0, 8))
        ttk.Button(bar, text="Show readme", command=self._show_readme).pack(side="left")
        if spec_has_form_fields(self.spec):
            self._add_named_filter_bar()
        groups = self.spec.get("groups") or []
        if not groups:
            ttk.Label(
                self,
                text="This script has no CLI parameters. Click Run to start it.",
            ).pack(anchor="w", pady=8)
            return

        form = ScrollForm(self)
        form.pack(fill="both", expand=True)
        inner = form.inner
        inner.columnconfigure(1, weight=1)

        row = 0
        if self.script.get("basename") == "async_traffic_report":
            row = self._add_traffic_payload_box(inner, row)
            row = self._add_name_catalog_status(inner, row)
        if self.script.get("basename") == "traffic_analysis":
            ttk.Label(
                inner,
                text=(
                    "Source to destination CSV is the first traffic report. "
                    "Destination to source CSV is optional. With both files "
                    "the workbook has Original-file1, Original-file2, "
                    "Flows-file1, and Flows-file2. Sheets A, C, E, G, and I "
                    "use the first file. Sheets B, D, F, H, and J use the "
                    "second file."
                ),
                wraplength=820,
                justify="left",
            ).grid(row=row, column=0, columnspan=3, sticky="w", pady=(0, 6))
            row += 1
        for group in groups:
            visible = [
                field
                for field in group["fields"]
                if field.get("dest") not in TIMEOUT_DESTS
                and field.get("dest") not in FILTER_CLI_DESTS
                and not (
                    self.script.get("basename") == "async_traffic_report"
                    and field.get("dest") in TRAFFIC_NAME_DESTS
                )
            ]
            if not visible:
                if (
                    self.script.get("basename") == "async_traffic_report"
                    and not self._traffic_names_added
                    and any(
                        field.get("dest") in TRAFFIC_NAME_DESTS
                        for field in group["fields"]
                    )
                ):
                    row = self._add_traffic_name_section(inner, row)
                    self._traffic_names_added = True
                continue
            title = group.get("title") or "options"
            if title in ("positional arguments", "options"):
                heading = "Parameters" if title == "options" else "Required"
            else:
                heading = title.replace("_", " ").title()
            ttk.Label(inner, text=heading, font=("", 11, "bold")).grid(
                row=row, column=0, columnspan=3, sticky="w", pady=(10, 4)
            )
            row += 1
            extra = (group.get("description") or "").strip()
            if extra:
                ttk.Label(inner, text=extra, wraplength=820, justify="left").grid(
                    row=row, column=0, columnspan=3, sticky="w", pady=(0, 4)
                )
                row += 1
            threshold_fields = []
            modifier_fields = []
            for field in visible:
                if is_subnet_modifier_field(field):
                    modifier_fields.append(field)
                    continue
                if is_subnet_threshold_field(field):
                    threshold_fields.append(field)
                    continue
                row = self._add_field(inner, row, field)
            for field in threshold_fields:
                row = self._add_subnet_threshold_field(inner, row, field)
            if modifier_fields:
                row = self._add_subnet_modifier_grid(inner, row, modifier_fields)

    def _show_readme(self):
        show_script_readme(
            self,
            self.script["basename"],
            self.script.get("title") or self.script["basename"],
        )

    def _add_field(self, parent, row, field):
        if (
            self.script.get("basename") == "async_traffic_report"
            and field.get("dest") in ("service", "exclude_service")
        ):
            title = "Service" if field.get("dest") == "service" else "Exclude service"
            return self._add_label_name_field(
                parent,
                row,
                field,
                title,
                (field.get("help") or "").strip(),
                catalog_key="services",
                empty_message="No matching service or process",
            )

        label = flag_for(field)
        if self.script.get("basename") == "traffic_analysis":
            if field.get("dest") == "input":
                label = "Source to destination CSV"
            elif field.get("dest") == "input_dst_src":
                label = "Destination to source CSV"
        if field.get("required") or field.get("positional"):
            label = label + " *"
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="nw", padx=(0, 8), pady=3)

        help_text = (field.get("help") or "").strip()
        default = field.get("default")

        if field.get("store_true"):
            var = tk.BooleanVar(value=bool(default))
            ttk.Checkbutton(parent, variable=var).grid(
                row=row, column=1, sticky="w", pady=3
            )
            add_field_help(parent, row, help_text or "Enable this option.", label)
            self.fields_state.append((field, var))
            return row + 1

        if field.get("nargs") == "?":
            enabled = tk.BooleanVar(value=False)
            extra = tk.StringVar()
            box = ttk.Frame(parent)
            ttk.Checkbutton(box, variable=enabled, text="pass this flag").pack(
                side="left"
            )
            entry = ttk.Entry(box, textvariable=extra, width=48)
            entry.pack(side="left", fill="x", expand=True, padx=(8, 0))
            if looks_like_directory(field):
                ttk.Button(
                    box,
                    text="Browse",
                    command=lambda v=extra, f=field: self._browse_directory(v),
                ).pack(side="left", padx=(6, 0))
            elif looks_like_file_path(field):
                ttk.Button(
                    box,
                    text="Browse",
                    command=lambda v=extra, f=field: self._browse(v, f),
                ).pack(side="left", padx=(6, 0))
            box.grid(row=row, column=1, sticky="ew", pady=3)
            add_field_help(parent, row, help_text, label)
            self.fields_state.append((field, (enabled, extra)))
            return row + 1

        if field.get("append") or field.get("default") == []:
            height = 12 if "paste" in (help_text or "").lower() else 4
            text = tk.Text(parent, height=height, width=56, wrap="word")
            text.grid(row=row, column=1, sticky="ew", pady=3)
            detail = help_text
            if detail and "per line" not in detail.lower():
                detail = detail + " One value per line."
            elif not detail:
                detail = "One value per line."
            add_field_help(parent, row, help_text or detail, label, detail)
            self.fields_state.append((field, ("append", text)))
            return row + 1

        var = tk.StringVar()
        if default not in (None, False, []) and not field.get("store_true"):
            var.set(str(default))

        if field.get("choices"):
            values = [""] + [str(c) for c in field["choices"]]
            ttk.Combobox(
                parent, textvariable=var, values=values, state="readonly", width=32
            ).grid(row=row, column=1, sticky="w", pady=3)
        else:
            box = ttk.Frame(parent)
            box.columnconfigure(0, weight=1)
            entry = ttk.Entry(box, textvariable=var, width=56)
            entry.grid(row=0, column=0, sticky="ew")
            if looks_like_directory(field):
                ttk.Button(
                    box,
                    text="Browse",
                    command=lambda v=var: self._browse_directory(v),
                ).grid(row=0, column=1, padx=(6, 0))
            elif looks_like_file_path(field):
                ttk.Button(
                    box,
                    text="Browse",
                    command=lambda v=var, f=field: self._browse(v, f),
                ).grid(row=0, column=1, padx=(6, 0))
            box.grid(row=row, column=1, sticky="ew", pady=3)

        add_field_help(parent, row, help_text, label)
        self.fields_state.append((field, var))
        return row + 1

    def _add_name_catalog_status(self, parent, row):
        self.name_catalog = {
            "rows": [],
            "services": [],
            "loading": False,
            "error": "",
            "listeners": [],
        }
        box = ttk.Frame(parent)
        self._catalog_status = tk.StringVar(
            value="Loading labels, label groups, IP lists, workloads, and services from the PCE..."
        )
        ttk.Label(box, textvariable=self._catalog_status, wraplength=640).pack(
            side="left"
        )
        self._catalog_retry = ttk.Button(
            box, text="Reload", command=self._start_name_catalog
        )
        self._catalog_retry.pack(side="left", padx=(8, 0))
        self._catalog_retry.state(["disabled"])
        box.grid(row=row, column=0, columnspan=3, sticky="w", pady=(0, 6))
        self.after(0, self._start_name_catalog)
        return row + 1

    def _catalog_timeouts(self):
        app = getattr(self, "app", None)
        if app is None:
            return None
        timeouts = {}
        for dest in ("sync_timeout", "async_timeout", "download_timeout"):
            var = getattr(app, "timeout_vars", {}).get(dest)
            if var is None:
                continue
            text = var.get().strip()
            if not text:
                continue
            try:
                timeouts[dest] = int(text)
            except ValueError:
                continue
        return timeouts or None

    def _start_name_catalog(self):
        catalog = self.name_catalog
        if catalog is None or catalog.get("loading"):
            return
        catalog["loading"] = True
        catalog["error"] = ""
        self._catalog_status.set(
            "Loading labels, label groups, IP lists, workloads, and services from the PCE..."
        )
        self._catalog_retry.state(["disabled"])
        for listener in list(catalog["listeners"]):
            listener()
        timeouts = self._catalog_timeouts()
        threading.Thread(
            target=self._load_name_catalog, args=(timeouts,), daemon=True
        ).start()

    def _load_name_catalog(self, timeouts):
        rows = []
        service_rows = []
        error = ""
        module = None
        try:
            module = traffic_report_module()
            loaded = module.load_label_name_catalog(timeouts)
            rows = loaded["names"]
            service_rows = loaded["services"]
        except Exception as exc:
            error = catalog_error_text(exc)

        def apply():
            self.name_catalog["rows"] = rows
            self.name_catalog["services"] = service_rows
            self.name_catalog["loading"] = False
            self.name_catalog["error"] = error
            if module is not None:
                self._traffic_api = module
            if error:
                self._catalog_status.set(error)
            else:
                label_count = sum(1 for row in rows if row["kind"] == "label")
                group_count = sum(1 for row in rows if row["kind"] == "group")
                ip_count = sum(1 for row in rows if row["kind"] == "ip_list")
                workload_count = sum(1 for row in rows if row["kind"] == "workload")
                service_count = len({row["service"] for row in service_rows})
                self._catalog_status.set(
                    "{} labels, {} label groups, {} IP lists, {} workloads, "
                    "and {} services loaded. "
                    "Type a name to see matches.".format(
                        label_count, group_count, ip_count, workload_count, service_count
                    )
                )
            self._catalog_retry.state(["!disabled"])
            for listener in list(self.name_catalog["listeners"]):
                listener()

        self.after(0, apply)

    def _add_label_name_field(
        self,
        parent,
        row,
        field,
        label,
        help_text,
        catalog_key="rows",
        empty_message="No matching label, label group, IP list, or workload",
    ):
        ttk.Label(parent, text=label).grid(
            row=row, column=0, sticky="nw", padx=(0, 8), pady=3
        )
        box = LabelNameField(
            parent,
            self,
            catalog_key=catalog_key,
            empty_message=empty_message,
        )
        box.frame.grid(row=row, column=1, sticky="ew", pady=3)
        detail = help_text
        if detail and "per line" not in detail.lower():
            detail = (
                detail
                + " One name per line. Matches appear as you type."
            )
        elif not detail:
            detail = "One name per line. Matches appear as you type."
        add_field_help(parent, row, help_text or detail, label, detail)
        self.fields_state.append((field, ("append", box.text)))
        if self.name_catalog is not None:
            self.name_catalog["listeners"].append(box.refresh)
        return row + 1

    def _apply_traffic_side(self):
        chosen = self._traffic_side_var.get() if self._traffic_side_var else ""
        show_either = chosen == TRAFFIC_SIDE_OR
        show_src = chosen == TRAFFIC_SIDE_BOTH or chosen == TRAFFIC_SIDE_SOURCE
        show_dst = chosen == TRAFFIC_SIDE_BOTH or chosen == TRAFFIC_SIDE_DEST
        for holder in self._traffic_src_rows:
            if show_src:
                holder.grid()
            else:
                holder.grid_remove()
        for holder in self._traffic_dst_rows:
            if show_dst:
                holder.grid()
            else:
                holder.grid_remove()
        for holder in self._traffic_either_rows:
            if show_either:
                holder.grid()
            else:
                holder.grid_remove()

    def _add_traffic_name_section(self, parent, row):
        ttk.Label(parent, text="Labels, workloads, IP lists, and addresses", font=("", 11, "bold")).grid(
            row=row, column=0, columnspan=3, sticky="w", pady=(10, 4)
        )
        row += 1
        ttk.Label(parent, text="Apply to").grid(
            row=row, column=0, sticky="nw", padx=(0, 8), pady=3
        )
        side = tk.StringVar(value=TRAFFIC_SIDE_BOTH)
        self._traffic_side_var = side
        self._traffic_src_rows = []
        self._traffic_dst_rows = []
        self._traffic_either_rows = []
        ttk.Combobox(
            parent,
            textvariable=side,
            values=list(TRAFFIC_SIDE_VALUES),
            state="readonly",
            width=36,
        ).grid(row=row, column=1, sticky="w", pady=3)
        add_field_help(
            parent,
            row,
            "Both shows source include, source exclude, destination include, "
            "and destination exclude. Source only or destination only shows "
            "that side. Source or destination shows one include and one "
            "exclude used for both sides.",
            "Apply to",
        )
        self.fields_state.append(
            (
                {
                    "dest": "traffic_side",
                    "option_strings": [],
                    "help": "Choose both source and destination, source only, destination only, or source or destination.",
                    "default": TRAFFIC_SIDE_BOTH,
                },
                side,
            )
        )
        row += 1
        include_help = (
            "Label, label group, IP list, workload hostname, or IPv4 address. "
            "Matching is case sensitive. A workload is shown as managed or "
            "unmanaged. Several names of the same key are OR. Different keys "
            "are AND. Several IP lists are OR. Several hostnames are OR. "
            "An IP list or hostname and a label must both match. "
            "An address with no mask is /32. A mask such as /24 is kept. "
            "An address is an alternative to the other selections."
        )
        exclude_help = (
            "Label, label group, IP list, workload hostname, or IPv4 address "
            "to exclude. Matching is case sensitive. A workload is shown as "
            "managed or unmanaged. Traffic that matches any of them is dropped. "
            "An address with no mask is /32."
        )
        either_include_help = (
            include_help
            + " This include is used for both the source and the destination, "
            "so a flow matches either side."
        )
        either_exclude_help = (
            exclude_help
            + " This exclude is used for both the source and the destination."
        )
        boxes = (
            ("traffic_src_include", "Source include", include_help, self._traffic_src_rows),
            ("traffic_src_exclude", "Source exclude", exclude_help, self._traffic_src_rows),
            ("traffic_dst_include", "Destination include", include_help, self._traffic_dst_rows),
            ("traffic_dst_exclude", "Destination exclude", exclude_help, self._traffic_dst_rows),
            ("traffic_either_include", "Include", either_include_help, self._traffic_either_rows),
            ("traffic_either_exclude", "Exclude", either_exclude_help, self._traffic_either_rows),
        )
        for dest, label, help_text, holders in boxes:
            holder = ttk.Frame(parent)
            holder.grid(row=row, column=0, columnspan=3, sticky="ew")
            holder.columnconfigure(1, weight=1)
            self._add_label_name_field(
                holder,
                0,
                {"dest": dest, "option_strings": [], "help": help_text},
                label,
                help_text,
            )
            holders.append(holder)
            row += 1
        side.trace_add("write", lambda *_a: self._apply_traffic_side())
        self._apply_traffic_side()
        return row

    def _add_subnet_threshold_field(self, parent, row, field):
        dest = field.get("dest") or ""
        if dest == "subnet_gt":
            label = "If prefix >"
        else:
            label = "If prefix <="
        ttk.Label(parent, text=label).grid(
            row=row, column=0, sticky="nw", padx=(0, 8), pady=3
        )
        initial = tk.StringVar()
        calculated = tk.StringVar()
        box = ttk.Frame(parent)
        ttk.Entry(box, textvariable=initial, width=4).pack(side="left")
        ttk.Label(box, text=" use ").pack(side="left")
        ttk.Entry(box, textvariable=calculated, width=4).pack(side="left")
        box.grid(row=row, column=1, sticky="w", pady=3)
        add_field_help(parent, row, (field.get("help") or "").strip(), label)
        self.fields_state.append((field, ("subnet_modifier", initial, calculated)))
        return row + 1

    def _add_subnet_modifier_grid(self, parent, row, fields):
        """Compact X=Y grid for --subnet-modifier-1 .. 32."""
        ttk.Label(parent, text="initial = calculated  (1–32, blank = skip)").grid(
            row=row, column=0, columnspan=3, sticky="w", pady=(0, 4)
        )
        row += 1
        grid = ttk.Frame(parent)
        grid.grid(row=row, column=0, columnspan=3, sticky="ew", pady=(0, 6))
        columns = 4
        for index, field in enumerate(fields):
            grid_row, grid_col = divmod(index, columns)
            cell = ttk.Frame(grid)
            cell.grid(row=grid_row, column=grid_col, sticky="w", padx=(0, 16), pady=2)
            number = index + 1
            dest = field.get("dest") or ""
            if dest.startswith("subnet_modifier_"):
                try:
                    number = int(dest.split("_")[-1])
                except ValueError:
                    pass
            ttk.Label(cell, text="{}:".format(number), width=3).pack(side="left")
            initial = tk.StringVar()
            calculated = tk.StringVar()
            ttk.Entry(cell, textvariable=initial, width=4).pack(side="left")
            ttk.Label(cell, text="=").pack(side="left", padx=2)
            ttk.Entry(cell, textvariable=calculated, width=4).pack(side="left")
            self.fields_state.append((field, ("subnet_modifier", initial, calculated)))
        return row + 1

    def _browse_directory(self, var):
        global _LAST_BROWSE_DIR
        path = filedialog.askdirectory(
            parent=self.winfo_toplevel(),
            title="Select directory",
            initialdir=default_browse_dir(self.script),
        )
        if path:
            path = os.path.abspath(path)
            _LAST_BROWSE_DIR = path
            var.set(path)

    def _browse(self, var, field=None):
        global _LAST_BROWSE_DIR
        kwargs = {
            "parent": self.winfo_toplevel(),
            "initialdir": default_browse_dir(self.script),
        }
        if field is not None:
            kwargs["filetypes"] = browse_filetypes(field)
            kind = file_field_kind(field)
            if kind == "csv":
                kwargs["title"] = "Select CSV file"
            elif kind == "json":
                kwargs["title"] = "Select JSON file"
            else:
                kwargs["title"] = "Select file"
        else:
            kwargs["title"] = "Select file"
            kwargs["filetypes"] = [("All files", "*.*")]
        path = filedialog.askopenfilename(**kwargs)
        if path:
            path = os.path.abspath(path)
            _LAST_BROWSE_DIR = os.path.dirname(path)
            var.set(path)

    def command(self, python):
        if self.script.get("basename") == "async_traffic_report":
            payload_cmd = self._traffic_payload_command(python)
            if payload_cmd is not None:
                return payload_cmd
            state = expand_traffic_side(self.fields_state)
        else:
            state = self.fields_state
        return build_command(python, self.script["path"], state)

    def _traffic_payload_text_value(self, widget=None):
        box = self._traffic_payload_text if widget is None else widget
        if box is None:
            return ""
        return box.get("1.0", "end").strip()

    def _traffic_payload_error_for(self, raw, label):
        if not raw:
            return ""
        try:
            traffic_report_module().load_query_payload(raw)
        except SystemExit as exc:
            return "{}: {}".format(label, exc)
        return ""

    def _traffic_payload_error(self):
        return self._traffic_payload_error_for(
            self._traffic_payload_text_value(), "Query 1"
        )

    def _traffic_field_state(self, flag):
        for field, state in self.fields_state:
            if flag_for(field) == flag:
                return field, state
        return None, None

    def _traffic_flag_enabled(self, flag):
        field, state = self._traffic_field_state(flag)
        if field is None or not hasattr(state, "get"):
            return False
        return bool(state.get())

    def _traffic_flag_text(self, flag):
        field, state = self._traffic_field_state(flag)
        if field is None or field.get("store_true") or not hasattr(state, "get"):
            return ""
        return str(state.get() or "").strip()

    def _saved_traffic_payload(self, raw):
        payload = traffic_report_module().load_query_payload(raw)
        body = json.dumps(payload, indent=2, sort_keys=True) + "\n"
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        directory = os.path.join(get_results_dir(__file__), "traffic_payloads")
        os.makedirs(directory, exist_ok=True)
        path = os.path.join(directory, "{}.json".format(digest))
        if not os.path.isfile(path):
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(body)
        return path

    def _traffic_payload_command(self, python):
        """When a payload box has JSON, run that query instead of the form filters."""
        raw = self._traffic_payload_text_value()
        raw2 = self._traffic_payload_text_value(self._traffic_payload_text_2)
        if not raw and not raw2:
            return None
        cmd = [python, self.script["path"]]
        if raw and raw2:
            cmd.extend(
                [
                    "--payload-file",
                    self._saved_traffic_payload(raw),
                    "--payload-file-2",
                    self._saved_traffic_payload(raw2),
                ]
            )
        else:
            cmd.extend(
                ["--payload-file", self._saved_traffic_payload(raw or raw2)]
            )
        # A pasted query replaces filters, dates, and services.
        # Timeouts and the maximum query window still apply.
        if self._traffic_flag_enabled("--long-query"):
            cmd.append("--long-query")
        window = self._traffic_flag_text("--long-query-window")
        if window:
            cmd.extend(["--long-query-window", window])
        if self._traffic_flag_enabled("--long-query") or window:
            cap = self._traffic_flag_text("--max-results")
            if cap:
                cmd.extend(["--max-results", cap])
        for flag in ("--sync-timeout", "--async-timeout", "--download-timeout"):
            text = self._traffic_flag_text(flag)
            if text:
                cmd.extend([flag, text])
        attempts = self._traffic_flag_text("--api-calls-attempts")
        if attempts:
            cmd.extend(["--api-calls-attempts", attempts])
        parallel = self._traffic_flag_text("--parallel-queries")
        if parallel:
            cmd.extend(["--parallel-queries", parallel])
        minimum = self._traffic_flag_text("--minimum-window")
        if minimum:
            cmd.extend(["--minimum-window", minimum])
        return cmd

    def missing_required(self):
        missing = []
        for field, state in self.fields_state:
            if not (field.get("required") or field.get("positional")):
                continue
            if field.get("positional"):
                value = state.get().strip() if hasattr(state, "get") else ""
                if not value:
                    missing.append(flag_for(field))
        return missing

    def _add_one_payload_box(self, parent, row, title, explanation, attr):
        ttk.Label(parent, text=title, font=("", 11, "bold")).grid(
            row=row, column=0, columnspan=3, sticky="w", pady=(0, 4)
        )
        row += 1
        ttk.Label(parent, text=explanation, wraplength=640).grid(
            row=row, column=0, columnspan=3, sticky="w", pady=(0, 4)
        )
        row += 1
        holder = ttk.Frame(parent)
        holder.grid(row=row, column=0, columnspan=3, sticky="ew", pady=(0, 8))
        holder.columnconfigure(0, weight=1)
        text = tk.Text(holder, height=12, wrap="none", undo=True, font="TkFixedFont")
        scroll = ttk.Scrollbar(holder, orient="vertical", command=text.yview)
        text.configure(yscrollcommand=scroll.set)
        text.grid(row=0, column=0, sticky="ew")
        scroll.grid(row=0, column=1, sticky="ns")
        setattr(self, attr, text)
        return row + 1

    def _add_traffic_payload_box(self, parent, row):
        row = self._add_one_payload_box(
            parent,
            row,
            "Query 1",
            "Paste a full Explorer query from the PCE UI. "
            "When this box is not empty, that JSON is the query. "
            "Filters, dates, and services below are not applied. "
            "Timeouts still apply. Dynamic query mode still splits the "
            "query's own start and end. Maximum query window duration, "
            "when set, is the ceiling for those windows.",
            "_traffic_payload_text",
        )
        return self._add_one_payload_box(
            parent,
            row,
            "Query 2",
            "Optional. Paste a second Explorer query. When both boxes are "
            "filled, both queries run at the same time. Their query names "
            "are made different. The first result file name starts with "
            "query1_ and the second with query2_.",
            "_traffic_payload_text_2",
        )

    def parameter_errors(self):
        """Return user-facing errors for form values (empty list if ok)."""
        errors = []
        for raw, label in (
            (self._traffic_payload_text_value(), "Query 1"),
            (self._traffic_payload_text_value(self._traffic_payload_text_2), "Query 2"),
        ):
            payload_error = self._traffic_payload_error_for(raw, label)
            if payload_error:
                errors.append(payload_error)
        if not spec_has_named_filters(self.spec):
            return errors
        try:
            mod = endpoint_corporate_subnets_module()
        except Exception:
            return errors
        _include, gt_pair, lte_pair, slots, filter_errors = collect_named_filter_values(
            self.fields_state, mod.parse_subnet_modifier
        )
        if filter_errors:
            return errors + list(filter_errors)
        _mapping, conflicts = mod.resolve_subnet_rules(slots, gt_pair, lte_pair)
        return errors + list(conflicts)


class ScheduleDialog(tk.Toplevel):
    def __init__(self, app, tab, cmd):
        super().__init__(app.root)
        self.app = app
        self.tab = tab
        self.cmd = cmd
        title = tab.script["basename"] if tab else "schedules"
        self.title("Schedule — {}".format(title))
        self.transient(app.root)
        self.resizable(True, True)
        self.minsize(720, 580)
        self._build()
        self.refresh_list()

    def _build(self):
        pad = {"padx": 10, "pady": 4}
        ttk.Label(
            self,
            text=(
                "Schedules live in this runner. Keep the window open so due "
                "jobs can start. An RDP logoff still stops the runner. "
                "If that script is already running you can skip, queue, or "
                "replace it. Kill-after stops a run that overruns."
            ),
            wraplength=760,
            justify="left",
        ).pack(anchor="w", **pad)

        ttk.Label(self, text="Command").pack(anchor="w", padx=10)
        preview = (
            subprocess.list2cmdline(self.cmd)
            if self.cmd
            else "(open a script tab and fill required fields to create a schedule)"
        )
        cmd_var = tk.StringVar(value=preview)
        ttk.Entry(self, textvariable=cmd_var, state="readonly").pack(
            fill="x", padx=10, pady=(0, 8)
        )

        freq = ttk.LabelFrame(self, text="When", padding=8)
        freq.pack(fill="x", padx=10, pady=4)
        self.freq_var = tk.StringVar(value="daily")
        self.time_var = tk.StringVar(value="06:00")
        self.hours_var = tk.StringVar(value="1")
        self.minutes_var = tk.StringVar(value="30")

        daily = ttk.Frame(freq)
        daily.pack(fill="x", pady=2)
        ttk.Radiobutton(
            daily, text="Daily at", variable=self.freq_var, value="daily"
        ).pack(side="left")
        ttk.Entry(daily, textvariable=self.time_var, width=6).pack(
            side="left", padx=(6, 4)
        )
        ttk.Label(daily, text="(local time, HH:MM)").pack(side="left")

        hourly = ttk.Frame(freq)
        hourly.pack(fill="x", pady=2)
        ttk.Radiobutton(
            hourly, text="Every", variable=self.freq_var, value="hourly"
        ).pack(side="left")
        ttk.Entry(hourly, textvariable=self.hours_var, width=4).pack(
            side="left", padx=(6, 4)
        )
        ttk.Label(hourly, text="hour(s)").pack(side="left")

        minutes = ttk.Frame(freq)
        minutes.pack(fill="x", pady=2)
        ttk.Radiobutton(
            minutes, text="Every", variable=self.freq_var, value="minutes"
        ).pack(side="left")
        ttk.Entry(minutes, textvariable=self.minutes_var, width=4).pack(
            side="left", padx=(6, 4)
        )
        ttk.Label(minutes, text="minute(s)").pack(side="left")

        rules = ttk.LabelFrame(self, text="If already running / time limit", padding=8)
        rules.pack(fill="x", padx=10, pady=4)
        self.if_running_var = tk.StringVar(value=IF_RUNNING_SKIP)
        ttk.Label(rules, text="If this script is already running:").pack(anchor="w")
        running_row = ttk.Frame(rules)
        running_row.pack(fill="x", pady=(2, 6))
        ttk.Radiobutton(
            running_row,
            text="Skip this run",
            variable=self.if_running_var,
            value=IF_RUNNING_SKIP,
        ).pack(side="left", padx=(0, 12))
        ttk.Radiobutton(
            running_row,
            text="Queue until it finishes",
            variable=self.if_running_var,
            value=IF_RUNNING_QUEUE,
        ).pack(side="left", padx=(0, 12))
        ttk.Radiobutton(
            running_row,
            text="Kill the running one and start this",
            variable=self.if_running_var,
            value=IF_RUNNING_REPLACE,
        ).pack(side="left")

        kill_row = ttk.Frame(rules)
        kill_row.pack(fill="x", pady=2)
        ttk.Label(kill_row, text="Kill after").pack(side="left")
        self.kill_after_var = tk.StringVar(value="0")
        ttk.Entry(kill_row, textvariable=self.kill_after_var, width=6).pack(
            side="left", padx=(6, 4)
        )
        ttk.Label(
            kill_row, text="minutes (0 = do not kill)"
        ).pack(side="left")

        misfire_row = ttk.Frame(rules)
        misfire_row.pack(fill="x", pady=(6, 0))
        self.misfire_var = tk.StringVar(value=MISFIRE_SKIP)
        ttk.Label(misfire_row, text="If the runner was closed at due time:").pack(
            side="left"
        )
        ttk.Radiobutton(
            misfire_row,
            text="Skip missed",
            variable=self.misfire_var,
            value=MISFIRE_SKIP,
        ).pack(side="left", padx=(8, 8))
        ttk.Radiobutton(
            misfire_row,
            text="Run once on catch-up",
            variable=self.misfire_var,
            value=MISFIRE_RUN,
        ).pack(side="left")

        ttk.Button(self, text="Create schedule", command=self.create).pack(
            anchor="w", padx=10, pady=8
        )

        ttk.Label(self, text="Existing schedules").pack(anchor="w", padx=10)
        list_frame = ttk.Frame(self)
        list_frame.pack(fill="both", expand=True, padx=10, pady=(0, 8))
        self.listbox = tk.Listbox(list_frame, height=8)
        scroll = ttk.Scrollbar(list_frame, command=self.listbox.yview)
        self.listbox.configure(yscrollcommand=scroll.set)
        self.listbox.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        buttons = ttk.Frame(self)
        buttons.pack(fill="x", padx=10, pady=(0, 10))
        ttk.Button(buttons, text="Enable / disable", command=self.toggle_selected).pack(
            side="left"
        )
        ttk.Button(buttons, text="Delete selected", command=self.delete_selected).pack(
            side="left", padx=(8, 0)
        )
        ttk.Button(buttons, text="Close", command=self.destroy).pack(side="right")

    def destroy(self):
        if getattr(self.app, "_schedule_dialog", None) is self:
            self.app._schedule_dialog = None
        super().destroy()

    def refresh_list(self):
        self.items = load_schedules()
        self.listbox.delete(0, "end")
        for item in self.items:
            self.listbox.insert("end", schedule_summary(item))
        self.app.refresh_schedule_status()

    def _selected_item(self):
        selection = self.listbox.curselection()
        if not selection:
            return None
        return self.items[selection[0]]

    def _positive_int(self, raw, label, minimum=1):
        try:
            value = int(str(raw).strip())
        except ValueError:
            raise ValueError("{} must be a whole number".format(label))
        if value < minimum:
            raise ValueError("{} must be >= {}".format(label, minimum))
        return value

    def create(self):
        if self.tab is None or not self.cmd:
            messagebox.showerror(
                "Schedule",
                "Select a script tab and fill required fields first.",
                parent=self,
            )
            return
        python = resolve_python_path(self.app.selected_python())
        if not python:
            messagebox.showerror(
                "Python executable",
                "Set a valid Python executable path first.",
                parent=self,
            )
            return
        missing = self.tab.missing_required()
        if missing:
            messagebox.showerror(
                "Missing parameter",
                "Fill in required fields: {}".format(", ".join(missing)),
                parent=self,
            )
            return
        param_errors = self.tab.parameter_errors()
        if param_errors:
            messagebox.showerror(
                "Conflicting parameters",
                "Fix the subnet settings before scheduling:\n\n{}".format(
                    "\n".join(param_errors)
                ),
                parent=self,
            )
            return
        freq = self.freq_var.get()
        try:
            time_hhmm = parse_hhmm(self.time_var.get()) if freq == "daily" else None
            every_hours = (
                self._positive_int(self.hours_var.get(), "hours")
                if freq == "hourly"
                else None
            )
            every_minutes = (
                self._positive_int(self.minutes_var.get(), "minutes")
                if freq == "minutes"
                else None
            )
            kill_after_min = self._positive_int(
                self.kill_after_var.get(), "kill after", minimum=0
            )
        except ValueError as exc:
            messagebox.showerror("Schedule", str(exc), parent=self)
            return

        now = datetime.now()
        ident = uuid.uuid4().hex[:10]
        item = normalize_schedule(
            {
                "id": ident,
                "basename": self.tab.script["basename"],
                "python": python,
                "script": self.tab.script["path"],
                "args": list(self.cmd[2:]),
                "frequency": freq,
                "time": time_hhmm,
                "every_hours": every_hours,
                "every_minutes": every_minutes,
                "if_running": self.if_running_var.get(),
                "kill_after_min": kill_after_min,
                "misfire": self.misfire_var.get(),
                "enabled": True,
                "log": os.path.join(SCHEDULES_DIR, "{}.log".format(ident)),
                "created": format_stored_dt(now),
                "next_run": format_stored_dt(next_occurrence({"frequency": freq, "time": time_hhmm, "every_hours": every_hours, "every_minutes": every_minutes}, now)),
            }
        )
        upsert_schedule(item)
        self.refresh_list()
        messagebox.showinfo(
            "Schedule created",
            "{}\n\nThe runner will start this job at the next due time.\nLog:\n{}".format(
                schedule_summary(item), item["log"]
            ),
            parent=self,
        )

    def toggle_selected(self):
        item = self._selected_item()
        if item is None:
            return
        item["enabled"] = not bool(item.get("enabled", True))
        if item["enabled"] and not item.get("next_run"):
            item["next_run"] = format_stored_dt(
                next_occurrence(item, datetime.now())
            )
        upsert_schedule(item)
        self.refresh_list()

    def delete_selected(self):
        item = self._selected_item()
        if item is None:
            return
        if not messagebox.askyesno(
            "Delete schedule",
            "Remove this scheduled run?\n\n{}".format(schedule_summary(item)),
            parent=self,
        ):
            return
        items = [
            entry for entry in load_schedules() if entry.get("id") != item.get("id")
        ]
        save_schedules(items)
        self.refresh_list()


class RunnerApp:
    def __init__(self, root, scripts, specs, title=DEFAULT_WINDOW_TITLE):
        self.root = root
        self.jobs = {}
        self.sched_queue = []
        self.queue = queue.Queue()
        self.tabs = {}
        self._schedule_dialog = None

        self.window_title = title
        root.title(title)
        root.geometry("1100x780")
        root.minsize(800, 560)

        header = ttk.Frame(root, padding=(10, 8, 10, 4))
        header.pack(side="top", fill="x")
        ttk.Label(
            header,
            text="Pick a page from the menu, or open one from OP Illumio - Dashboard. "
            "Config holds the read-only account and the optional admin account.",
        ).pack(anchor="w")

        python_row = ttk.Frame(header)
        python_row.pack(fill="x", pady=(8, 0))
        ttk.Label(python_row, text="Python executable").pack(side="left")
        self.python_var = tk.StringVar(value=default_python_path())
        python_entry = ttk.Entry(python_row, textvariable=self.python_var)
        python_entry.pack(side="left", fill="x", expand=True, padx=(8, 6))
        ttk.Button(
            python_row, text="Browse…", command=self._browse_python
        ).pack(side="left")
        self.python_var.trace_add("write", lambda *_a: self.refresh_command())

        timeouts = ttk.LabelFrame(
            header,
            text="HTTP timeouts (seconds; 0 = no limit)",
            padding=(8, 4, 8, 6),
        )
        timeouts.pack(fill="x", pady=(8, 0))
        self.timeout_vars = {}
        for dest, _flag, label, default in TIMEOUT_UI_FIELDS:
            cell = ttk.Frame(timeouts)
            cell.pack(side="left", padx=(0, 16))
            ttk.Label(cell, text=label).pack(side="left", padx=(0, 6))
            var = tk.StringVar(value=str(default))
            self.timeout_vars[dest] = var
            entry = ttk.Entry(cell, textvariable=var, width=8)
            entry.pack(side="left")
            var.trace_add("write", lambda *_a: self.refresh_command())

        install_hidden_notebook_style(root)
        self.scripts = scripts
        self.specs = specs
        self._settings_path = os.path.join(RESULTS_DIR, "ui_settings.json")
        self.ui_rows = load_ui_settings(
            self._settings_path, scripts, HIDDEN_SCRIPTS
        )
        self._tab_bar = PageMenu(
            root,
            [DASHBOARD_TAB_NAME, CONFIG_TAB_NAME, SETTINGS_TAB_NAME],
            self._select_script_tab,
        )
        self._tab_bar.pack(side="top", fill="x", padx=10, pady=(4, 0))

        self.notebook = ttk.Notebook(root, style=HIDDEN_NOTEBOOK_STYLE)
        dashboard = DashboardTab(self.notebook, self)
        self.tabs[DASHBOARD_TAB_NAME] = dashboard
        config_tab = DualPceConfigTab(
            self.notebook,
            readonly_file=CONFIG_FILE,
            admin_file=ADMIN_CONFIG_FILE,
        )
        config_tab.app = self
        self.tabs[CONFIG_TAB_NAME] = config_tab
        settings_tab = UiSettingsTab(
            self.notebook,
            self.ui_rows,
            self._settings_path,
            self._save_ui_settings,
        )
        settings_tab.app = self
        self.tabs[SETTINGS_TAB_NAME] = settings_tab
        self._apply_ui_settings(self.ui_rows, select=DASHBOARD_TAB_NAME)

        # Output and the parameter form are packed by ``_apply_pane_layout``.
        # Hiding native notebook tabs makes the notebook request the full form
        # height, so packing it first with expand=True left the log at zero
        # height. Both panes start visible and share the space between the
        # tab bar and the command line.
        self.out_frame = ttk.Frame(root, padding=(10, 0, 10, 10))
        self.output = tk.Text(self.out_frame, height=14, wrap="word", state="disabled")
        out_scroll = ttk.Scrollbar(self.out_frame, command=self.output.yview)
        self.output.configure(yscrollcommand=out_scroll.set)
        self.output.pack(side="left", fill="both", expand=True)
        out_scroll.pack(side="right", fill="y")
        self.output_label = ttk.Label(root, text="Output")

        self.cmd_var = tk.StringVar()
        self.command_entry = ttk.Entry(root, textvariable=self.cmd_var, state="readonly")
        self.command_label = ttk.Label(root, text="Command")

        self.controls = ttk.Frame(root, padding=(10, 0, 10, 6))
        self.run_btn = ttk.Button(self.controls, text="Run", command=self.start_run)
        self.run_btn.pack(side="left")
        self.stop_btn = ttk.Button(
            self.controls, text="Stop", command=self.stop_run, state="disabled"
        )
        self.stop_btn.pack(side="left", padx=(8, 0))
        self.schedule_btn = ttk.Button(
            self.controls, text="Schedule…", command=self.open_schedule
        )
        self.schedule_btn.pack(side="left", padx=(8, 0))
        self._params_visible = True
        self._output_visible = False
        self.params_btn = ttk.Button(
            self.controls, text="Hide parameters", command=self._toggle_parameters
        )
        self.params_btn.pack(side="left", padx=(16, 0))
        self.output_btn = ttk.Button(
            self.controls, text="Hide output", command=self._toggle_output
        )
        self.output_btn.pack(side="left", padx=(8, 0))
        self.status = ttk.Label(self.controls, text="Idle")
        self.status.pack(side="left", padx=(16, 0))
        self.schedule_status = ttk.Label(self.controls, text="")
        self.schedule_status.pack(side="right")
        self.refresh_schedule_status()
        self._apply_pane_layout()

        self.notebook.bind("<<NotebookTabChanged>>", self._on_script_tab_changed)
        self._update_run_controls()
        self.refresh_command()
        self.root.after(150, self._drain_queue)
        self.root.after(SCHEDULER_TICK_MS, self._scheduler_tick)
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    def _apply_pane_layout(self):
        """Show the parameter form, the output log, or both.

        The command line and Run controls stay visible. Pack order is
        bottom-up so the log sits under the command and the form fills
        the space under the tab bar.
        """
        for widget in (
            self.notebook,
            self.controls,
            self.command_label,
            self.command_entry,
            self.output_label,
            self.out_frame,
        ):
            widget.pack_forget()
        if self._output_visible:
            self.out_frame.pack(side="bottom", fill="both", expand=True)
            self.output_label.pack(side="bottom", anchor="w", padx=10)
        self.command_entry.pack(side="bottom", fill="x", padx=10, pady=(0, 6))
        self.command_label.pack(side="bottom", anchor="w", padx=10)
        self.controls.pack(side="bottom", fill="x")
        if self._params_visible:
            self.notebook.pack(
                side="top", fill="both", expand=True, padx=10, pady=(0, 6)
            )
        self.params_btn.configure(
            text="Hide parameters" if self._params_visible else "Show parameters"
        )
        self.output_btn.configure(
            text="Hide output" if self._output_visible else "Show output"
        )

    def _reveal_output(self):
        """Show the log when a run starts. Parameters stay as they are."""
        if self._output_visible:
            return
        self._output_visible = True
        self._apply_pane_layout()

    def _toggle_parameters(self):
        if self._params_visible and not self._output_visible:
            self._output_visible = True
        self._params_visible = not self._params_visible
        self._apply_pane_layout()

    def _toggle_output(self):
        if self._output_visible and not self._params_visible:
            self._params_visible = True
        self._output_visible = not self._output_visible
        self._apply_pane_layout()

    def _save_ui_settings(self, rows):
        save_ui_settings(self._settings_path, rows)
        self._apply_ui_settings(rows, select=SETTINGS_TAB_NAME)
        self.tabs[SETTINGS_TAB_NAME].reload(rows)

    def _apply_ui_settings(self, rows, select=None):
        """Show the dashboard, then Config and the scripts marked visible.

        The dashboard stays first. Config stays in the menu. UI settings
        stays last.
        """
        self.ui_rows = rows
        by_name = {script["basename"]: script for script in self.scripts}
        for row in rows:
            script = by_name.get(row["basename"])
            if script is not None:
                script["title"] = row["title"]
                script["visible"] = bool(row["visible"])
                script["order"] = int(row["order"])
        for tab_id in list(self.notebook.tabs()):
            self.notebook.forget(tab_id)
        names = []
        shown = set()
        self.notebook.add(self.tabs[DASHBOARD_TAB_NAME], text=DASHBOARD_TAB_NAME)
        names.append(DASHBOARD_TAB_NAME)
        shown.add(DASHBOARD_TAB_NAME)
        config_title = CONFIG_TAB_NAME
        for row in rows:
            if row["basename"] == CONFIG_TAB_NAME:
                config_title = row["title"] or CONFIG_TAB_NAME
                break
        self.notebook.add(self.tabs[CONFIG_TAB_NAME], text=CONFIG_TAB_NAME)
        names.append(config_title)
        shown.add(CONFIG_TAB_NAME)
        for row in sorted(rows, key=lambda item: item["order"]):
            if not row["visible"]:
                continue
            if row["basename"] in _FIXED_TAB_NAMES:
                continue
            script = by_name.get(row["basename"])
            if script is None:
                continue
            tab = self.tabs.get(script["basename"])
            if tab is None:
                spec = self.specs.get(script["basename"]) or {
                    "description": "",
                    "groups": [],
                }
                tab = ScriptTab(self.notebook, script, spec)
                tab.app = self
                self.tabs[script["basename"]] = tab
            self.notebook.add(tab, text=script["basename"])
            names.append(script["title"])
            shown.add(script["basename"])
        self.notebook.add(self.tabs[SETTINGS_TAB_NAME], text=SETTINGS_TAB_NAME)
        names.append(SETTINGS_TAB_NAME)
        shown.add(SETTINGS_TAB_NAME)
        target = select if select in shown else DASHBOARD_TAB_NAME
        if target not in shown:
            target = DASHBOARD_TAB_NAME
        self.notebook.select(self.tabs[target])
        index = self.notebook.index(self.notebook.select())
        self._tab_bar.set_names(names, selected=index)
        self.tabs[DASHBOARD_TAB_NAME].reload()

    def loaded_script_basenames(self):
        """Basenames of script pages currently attached to the notebook."""
        names = []
        if not getattr(self, "notebook", None):
            return names
        try:
            tab_ids = self.notebook.tabs()
        except tk.TclError:
            return names
        for tab_id in tab_ids:
            text = self.notebook.tab(tab_id, "text")
            if text not in _FIXED_TAB_NAMES:
                names.append(text)
        return names

    def select_tab_by_basename(self, basename):
        tab = self.tabs.get(basename)
        if tab is None:
            return
        try:
            self.notebook.select(tab)
        except tk.TclError:
            return

    def _select_script_tab(self, index):
        self.notebook.select(index)

    def _on_script_tab_changed(self, _event=None):
        try:
            index = self.notebook.index(self.notebook.select())
        except tk.TclError:
            return
        self._tab_bar.set_selected(index)
        self._update_run_controls()
        self.refresh_command()

    def current_tab(self):
        idx = self.notebook.index(self.notebook.select())
        name = self.notebook.tab(idx, "text")
        return self.tabs[name]

    def spec_timeout_dests(self, spec):
        dests = set()
        for group in (spec or {}).get("groups") or []:
            for field in group.get("fields") or []:
                dest = field.get("dest")
                if dest in TIMEOUT_DESTS:
                    dests.add(dest)
        return dests

    def selected_python(self):
        return self.python_var.get().strip() or default_python_path()

    def _browse_python(self):
        kwargs = {"parent": self.root, "title": "Select Python executable"}
        if sys.platform == "win32":
            kwargs["filetypes"] = [
                ("Python", "python.exe"),
                ("Executables", "*.exe"),
                ("All files", "*.*"),
            ]
            kwargs["initialfile"] = "python.exe"
        path = filedialog.askopenfilename(**kwargs)
        if path:
            self.python_var.set(path)

    def command_with_timeouts(self, tab):
        cmd = tab.command(self.selected_python())
        dests = self.spec_timeout_dests(tab.spec)
        for dest, flag, _label, _default in TIMEOUT_UI_FIELDS:
            if dest not in dests:
                continue
            value = self.timeout_vars[dest].get().strip()
            if value:
                cmd.extend([flag, value])
        return cmd

    def _showing_config(self):
        try:
            tab = self.current_tab()
        except (tk.TclError, KeyError):
            return False
        return bool(getattr(tab, "is_config_page", False))

    def refresh_command(self):
        if not getattr(self, "notebook", None) or not getattr(self, "cmd_var", None):
            return
        if self._showing_config():
            self.cmd_var.set("")
            return
        try:
            cmd = self.command_with_timeouts(self.current_tab())
            self.cmd_var.set(subprocess.list2cmdline(cmd))
        except Exception:
            self.cmd_var.set("")

    def append_output(self, text):
        self.output.configure(state="normal")
        self.output.insert("end", text)
        self.output.see("end")
        self.output.configure(state="disabled")

    def refresh_schedule_status(self):
        if not getattr(self, "schedule_status", None):
            return
        items = [item for item in load_schedules() if item.get("enabled", True)]
        queued = len(self.sched_queue)
        running = sum(1 for job in self.jobs.values() if job.get("kind") == "scheduled")
        if not items and not queued and not running:
            self.schedule_status.configure(text="No scheduled runs")
            return
        nxt = None
        for item in items:
            due = parse_stored_dt(item.get("next_run"))
            if due and (nxt is None or due < nxt):
                nxt = due
        parts = ["{} enabled".format(len(items))]
        if running:
            parts.append("{} running".format(running))
        if queued:
            parts.append("{} queued".format(queued))
        if nxt:
            parts.append("next {}".format(nxt.strftime("%Y-%m-%d %H:%M")))
        self.schedule_status.configure(text="Schedule: " + " · ".join(parts))

    def open_schedule(self):
        if self._showing_config():
            return
        tab = self.current_tab()
        cmd = None
        python = resolve_python_path(self.selected_python())
        if python and not tab.missing_required():
            self.python_var.set(python)
            cmd = self.command_with_timeouts(tab)
        dialog = ScheduleDialog(self, tab, cmd)
        self._schedule_dialog = dialog

        def _close():
            self._schedule_dialog = None
            dialog.destroy()

        dialog.protocol("WM_DELETE_WINDOW", _close)

    def _jobs_for_basename(self, basename):
        return [
            job for job in self.jobs.values() if job.get("basename") == basename
        ]

    def _update_run_controls(self):
        tab = None
        try:
            tab = self.current_tab()
        except Exception:
            pass
        config_page = bool(tab and getattr(tab, "is_config_page", False))
        basename = None if config_page or tab is None else tab.script["basename"]
        busy = bool(basename and self._jobs_for_basename(basename))
        any_jobs = bool(self.jobs)
        self.run_btn.configure(state="disabled" if busy or config_page else "normal")
        if getattr(self, "schedule_btn", None) is not None:
            self.schedule_btn.configure(state="disabled" if config_page else "normal")
        self.stop_btn.configure(state="normal" if any_jobs else "disabled")
        self.status.configure(text=running_status_text(self.jobs.values()))
        self.root.title(running_window_title(self.window_title, self.jobs.values()))
        self.refresh_schedule_status()

    def _append_job_log(self, job, text):
        append_run_log((job or {}).get("log"), text)

    def _announce_log_file(self, job):
        path = (job or {}).get("log")
        if not path or (job or {}).get("kind") != "manual":
            return
        notice = "Log file: {}\n".format(path)
        self.append_output(notice)
        self._append_job_log(job, notice)

    def _spawn_process(self, cmd, job_key, basename, kind, schedule_id, kill_after_min, log_path, clear_output):
        if clear_output:
            self.output.configure(state="normal")
            self.output.delete("1.0", "end")
            self.output.configure(state="disabled")
        header = "$ {}\n\n".format(subprocess.list2cmdline(cmd))
        if kind == "scheduled":
            header = "[scheduler] starting {} ({})\n{}".format(
                basename, job_key, header
            )
        self.append_output(header)
        try:
            env = os.environ.copy()
            env["PYTHONUNBUFFERED"] = "1"
            proc = subprocess.Popen(
                cmd,
                cwd=PROJECT_ROOT,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                env=env,
            )
        except OSError as exc:
            fail = "Failed to start: {}\n".format(exc)
            self.append_output(fail)
            append_run_log(log_path, header + fail)
            if kind == "manual" and log_path:
                notice = "Log file: {}\n".format(log_path)
                self.append_output(notice)
                append_run_log(log_path, notice)
            return None
        job = {
            "key": job_key,
            "proc": proc,
            "kind": kind,
            "basename": basename,
            "schedule_id": schedule_id,
            "started": datetime.now(),
            "kill_after_min": int(kill_after_min or 0),
            "log": log_path,
            "killed": False,
        }
        self.jobs[job_key] = job
        self._append_job_log(job, header)
        threading.Thread(
            target=self._reader, args=(job_key, proc), daemon=True
        ).start()
        self._update_run_controls()
        return job

    def start_run(self):
        if self._showing_config():
            return
        tab = self.current_tab()
        basename = tab.script["basename"]
        if self._jobs_for_basename(basename):
            messagebox.showerror(
                "Already running",
                "{} is already running. Stop it first, or schedule "
                "a job with Queue / Replace.".format(basename),
            )
            return
        missing = tab.missing_required()
        if missing:
            messagebox.showerror(
                "Missing parameter",
                "Fill in required fields: {}".format(", ".join(missing)),
            )
            return
        param_errors = tab.parameter_errors()
        if param_errors:
            messagebox.showerror(
                "Conflicting parameters",
                "Fix the subnet settings before running:\n\n{}".format(
                    "\n".join(param_errors)
                ),
            )
            return
        python = resolve_python_path(self.selected_python())
        if not python:
            messagebox.showerror(
                "Python executable",
                "Set a valid Python executable path "
                "(the interpreter used to run the selected script).",
            )
            return
        self.python_var.set(python)
        cmd = self.command_with_timeouts(tab)
        self.refresh_command()
        self._reveal_output()
        self._spawn_process(
            cmd,
            job_key="manual:{}".format(basename),
            basename=basename,
            kind="manual",
            schedule_id=None,
            kill_after_min=0,
            log_path=manual_run_log_path(basename),
            clear_output=True,
        )

    def _schedule_cmd(self, item):
        python = resolve_python_path(item.get("python") or "") or item.get("python")
        script = item.get("script")
        if not python or not script:
            return None
        return [python, script] + list(item.get("args") or [])

    def _advance_next_run(self, item, now):
        item["next_run"] = format_stored_dt(next_occurrence(item, now))
        upsert_schedule(item)

    def _start_scheduled_item(self, item, reason="due"):
        basename = item.get("basename")
        cmd = self._schedule_cmd(item)
        if not cmd:
            self.append_output(
                "[scheduler] {} has no python/script path; disabled\n".format(
                    basename
                )
            )
            item["enabled"] = False
            upsert_schedule(item)
            return
        running = self._jobs_for_basename(basename)
        policy = item.get("if_running") or IF_RUNNING_SKIP
        if running:
            if policy == IF_RUNNING_SKIP:
                self.append_output(
                    "[scheduler] skip {}: already running ({})\n".format(
                        basename, reason
                    )
                )
                return
            if policy == IF_RUNNING_QUEUE:
                if item.get("id") not in self.sched_queue:
                    self.sched_queue.append(item["id"])
                    self.append_output(
                        "[scheduler] queued {} until the current run finishes\n".format(
                            basename
                        )
                    )
                self.refresh_schedule_status()
                return
            if policy == IF_RUNNING_REPLACE:
                self.append_output(
                    "[scheduler] replacing running {} with a new scheduled run\n".format(
                        basename
                    )
                )
                for job in list(running):
                    self._terminate_job(job, reason="replaced")
        now = datetime.now()
        item["last_run"] = format_stored_dt(now)
        upsert_schedule(item)
        self._spawn_process(
            cmd,
            job_key="sched:{}:{}".format(item["id"], format_stored_dt(now)),
            basename=basename,
            kind="scheduled",
            schedule_id=item.get("id"),
            kill_after_min=item.get("kill_after_min") or 0,
            log_path=item.get("log"),
            clear_output=not self.jobs,
        )

    def _drain_sched_queue(self):
        if not self.sched_queue:
            return
        remaining = []
        by_id = {item.get("id"): item for item in load_schedules()}
        for ident in self.sched_queue:
            item = by_id.get(ident)
            if item is None or not item.get("enabled", True):
                continue
            if self._jobs_for_basename(item.get("basename")):
                remaining.append(ident)
                continue
            self._start_scheduled_item(item, reason="queued")
        self.sched_queue = remaining

    def _due_schedules(self, now):
        due = []
        changed = False
        for item in load_schedules():
            if not item.get("enabled", True):
                continue
            nxt = parse_stored_dt(item.get("next_run"))
            if nxt is None:
                item["next_run"] = format_stored_dt(next_occurrence(item, now))
                upsert_schedule(item)
                changed = True
                continue
            if nxt > now:
                continue
            misfire = item.get("misfire") or MISFIRE_SKIP
            late = (now - nxt) > timedelta(minutes=2)
            self._advance_next_run(item, now)
            changed = True
            if late and misfire == MISFIRE_SKIP:
                self.append_output(
                    "[scheduler] skipped missed {} (was due {})\n".format(
                        item.get("basename"), nxt.strftime("%Y-%m-%d %H:%M")
                    )
                )
                continue
            due.append(item)
        if changed:
            self.refresh_schedule_status()
            if self._schedule_dialog is not None:
                try:
                    self._schedule_dialog.refresh_list()
                except tk.TclError:
                    self._schedule_dialog = None
        return due

    def _scheduler_tick(self):
        now = datetime.now()
        for job in list(self.jobs.values()):
            limit = int(job.get("kill_after_min") or 0)
            if limit <= 0 or job.get("killed"):
                continue
            elapsed = (now - job["started"]).total_seconds()
            if elapsed >= limit * 60:
                job["killed"] = True
                self.append_output(
                    "[scheduler] killing {} after {} minute(s)\n".format(
                        job["basename"], limit
                    )
                )
                self._terminate_job(job, reason="time limit")
        for item in self._due_schedules(now):
            self._start_scheduled_item(item, reason="due")
        self._drain_sched_queue()
        self._update_run_controls()
        self.root.after(SCHEDULER_TICK_MS, self._scheduler_tick)

    def _terminate_job(self, job, reason="stopped"):
        proc = job.get("proc")
        if proc is None or proc.poll() is not None:
            return
        self._append_job_log(
            job, "[runner] terminating ({})\n".format(reason)
        )
        try:
            proc.terminate()
        except OSError:
            return
        self.root.after(4000, lambda j=job: self._kill_if_still_running(j))

    def _kill_if_still_running(self, job):
        proc = job.get("proc")
        if proc is None or proc.poll() is not None:
            return
        try:
            proc.kill()
        except OSError:
            pass

    def _reader(self, job_key, proc):
        try:
            for line in proc.stdout:
                self.queue.put(("line", job_key, line))
        finally:
            code = proc.wait()
            self.queue.put(("done", job_key, code))

    def _drain_queue(self):
        try:
            while True:
                event = self.queue.get_nowait()
                kind = event[0]
                if kind == "line":
                    _kind, job_key, line = event
                    job = self.jobs.get(job_key)
                    prefix = ""
                    if job and job.get("kind") == "scheduled":
                        prefix = "[{}] ".format(job.get("basename") or "job")
                    text = "{}{}".format(prefix, line)
                    self.append_output(text)
                    if job:
                        self._append_job_log(job, text)
                        parsed = parse_progress_line(line)
                        if parsed:
                            job["progress"] = parsed
                            self._update_run_controls()
                elif kind == "done":
                    _kind, job_key, code = event
                    job = self.jobs.pop(job_key, None)
                    basename = (job or {}).get("basename") or job_key
                    ended = "\n[exit {}] {}\n".format(code, basename)
                    if job and job.get("killed"):
                        ended = "\n[killed / exit {}] {}\n".format(code, basename)
                    self.append_output(ended)
                    if job:
                        self._append_job_log(job, ended)
                        self._announce_log_file(job)
                    self._drain_sched_queue()
                    self._update_run_controls()
        except queue.Empty:
            pass
        self.root.after(150, self._drain_queue)

    def stop_run(self):
        if not self.jobs:
            return
        self.status.configure(text="Stopping…")
        for job in list(self.jobs.values()):
            self._terminate_job(job, reason="stop")

    def on_close(self):
        for job in list(self.jobs.values()):
            self._terminate_job(job, reason="window closed")
        self.root.destroy()


def load_specs(scripts):
    specs = {}
    for script in scripts:
        if not script["has_parser"]:
            specs[script["basename"]] = {"description": "", "groups": []}
            continue
        try:
            specs[script["basename"]] = introspect_script(script["path"])
        except Exception as exc:
            specs[script["basename"]] = {
                "description": "Could not read parameters: {}".format(exc),
                "groups": [],
            }
    return specs


def parse_ui_args(argv):
    """Read this runner's own options. ``--introspect`` never reaches here."""
    parser = argparse.ArgumentParser(
        prog=os.path.basename(THIS_FILE),
        description="Desktop UI to run the drivers in {}.".format(
            os.path.basename(SCRIPTS_DIR)
        ),
    )
    parser.add_argument(
        "--title",
        default=DEFAULT_WINDOW_TITLE,
        metavar="TEXT",
        help="Main window title (default: %(default)s).",
    )
    return parser.parse_args(argv)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "--introspect":
        spec = introspect_script(argv[1])
        sys.stdout.write(json.dumps(spec))
        return 0

    # Parse before load_specs(): introspection monkeypatches
    # ArgumentParser.parse_args, which would break any parsing done after it.
    args = parse_ui_args(argv)

    scripts = discover_scripts()
    if not scripts:
        print("No scripts found in {}".format(SCRIPTS_DIR))
        return 1
    specs = load_specs(scripts)
    root = tk.Tk()
    try:
        root.tk.call("tk", "scaling", 1.15)
    except tk.TclError:
        pass
    RunnerApp(root, scripts, specs, title=args.title)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
