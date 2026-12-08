"""Per-script tab titles and the readme shown by the runner UIs."""

import json
import os
import tkinter as tk
from tkinter import ttk

from core_py.pce_config_tab import CONFIG_TAB_NAME

_CORE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(_CORE_DIR)
SCRIPT_DOCS_DIR = os.path.join(PROJECT_ROOT, "docs", "scripts")

DEFAULT_TITLES = {
    "async_labels": "Labels export",
    "async_traffic_report": "Traffic Report",
    "combine_traffic_windows": "Combine traffic windows",
    "async_vens": "VENs export",
    "async_workloads": "Workloads export",
    "cleanup_results": "Results cleanup",
    "host_address_check": "Host address check",
    "subnet_cover": "Subnet cover",
    "traffic_analysis": "Traffic analysis",
    "Endpoint_Corporate_Subnets": "Endpoint subnets",
    "Events_PCE_Report_Daily": "Daily events",
    "Illumio_Express_Check": "Illumio Express",
    "Idle_VEN_Compatibility_Report": "Idle VEN Compatibility",
    "VEN_Ctl_Status_Report": "VEN local status",
    "Workload_Export": "Workload Export",
    "Workload_VEN_Detail": "Workload and VEN detail",
    "CMDB_Workload_Map": "CMDB workload map",
    "update_workload_label_bulk": "Bulk label update",
    "update_managed_workload": "CMDB managed workload update",
    "ven_enforcement_change": "Enforcement change",
}


# One line beside a dashboard link. Only pages in this checkout.
SCRIPT_BLURBS = {
    CONFIG_TAB_NAME: "Set the PCE address and accounts",
    "UI settings": "Choose which pages appear, and their order",
    "Workload_Export": "Download workloads from the PCE to a CSV",
    "async_traffic_report": "Download traffic flows from Explorer to a CSV",
    "Idle_VEN_Compatibility_Report": "Check idle VENs and save a compatibility CSV",
}


def default_script_title(basename):
    """Short tab label used until the operator renames the script."""
    return DEFAULT_TITLES.get(basename) or basename.replace("_", " ")


def dashboard_blurb(basename):
    """Short dashboard description, or empty when this page has none."""
    return SCRIPT_BLURBS.get(basename) or ""


def script_blurb(basename):
    """Short dashboard description, or empty when this script has none."""
    return dashboard_blurb(basename)


def load_script_titles(path):
    """Return saved title overrides. Missing or unreadable files yield {}."""
    if not path or not os.path.isfile(path):
        return {}
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    titles = {}
    for key, value in data.items():
        text = str(value or "").strip()
        if text:
            titles[str(key)] = text
    return titles


def save_script_titles(path, titles):
    """Write title overrides. ``titles`` maps script basename to tab text."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(titles, handle, indent=2, sort_keys=True)
        handle.write("\n")


def _clean_row(raw, basename):
    """One saved script row, or None when the record is unusable."""
    if not isinstance(raw, dict):
        return None
    title = str(raw.get("title") or "").strip() or default_script_title(basename)
    visible = raw.get("visible")
    if not isinstance(visible, bool):
        visible = None
    order = raw.get("order")
    if isinstance(order, bool) or not isinstance(order, int):
        try:
            order = int(order)
        except (TypeError, ValueError):
            order = None
    if order is not None and order < 1:
        order = None
    return {"basename": basename, "title": title, "visible": visible, "order": order}


def load_ui_settings(path, scripts, hidden_basenames):
    """Merge the settings file with the scripts that exist now.

    A missing file uses the default title, hides basenames in
    ``hidden_basenames``, and orders the shown scripts A–Z by title.
    Titles previously saved in ``script_titles.json`` beside ``path`` are
    picked up when the settings file does not exist yet.
    """
    saved = {}
    title_overrides = {}
    if path and os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            data = {}
        records = data.get("scripts") if isinstance(data, dict) else None
        if isinstance(records, list):
            for raw in records:
                name = str((raw or {}).get("basename") or "").strip() if isinstance(raw, dict) else ""
                row = _clean_row(raw, name) if name else None
                if row:
                    saved[name] = row
    elif path:
        title_overrides = load_script_titles(
            os.path.join(os.path.dirname(path), "script_titles.json")
        )

    hidden = set(hidden_basenames or ())
    pending = []
    config_saved = saved.get(CONFIG_TAB_NAME)
    if config_saved:
        pending.append(
            {
                "basename": CONFIG_TAB_NAME,
                "title": config_saved["title"] or CONFIG_TAB_NAME,
                "visible": True if config_saved["visible"] is None else bool(config_saved["visible"]),
                "order": config_saved["order"] if isinstance(config_saved["order"], int) else 0,
            }
        )
    else:
        pending.append(
            {
                "basename": CONFIG_TAB_NAME,
                "title": CONFIG_TAB_NAME,
                "visible": True,
                "order": 0,
            }
        )
    for script in scripts:
        basename = script["basename"]
        previous = saved.get(basename)
        if previous:
            title = previous["title"]
            visible = previous["visible"]
            order = previous["order"]
            if visible is None:
                visible = basename not in hidden
        else:
            title = title_overrides.get(basename) or default_script_title(basename)
            visible = basename not in hidden
            order = None
        pending.append(
            {
                "basename": basename,
                "title": title,
                "visible": bool(visible),
                "order": order,
            }
        )

    numbered = [row for row in pending if isinstance(row["order"], int)]
    fresh = [row for row in pending if not isinstance(row["order"], int)]
    numbered.sort(key=lambda row: (row["order"], row["title"].casefold(), row["basename"].casefold()))
    fresh.sort(
        key=lambda row: (
            not row["visible"],
            row["title"].casefold(),
            row["basename"].casefold(),
        )
    )
    rows = []
    for index, row in enumerate(numbered + fresh, start=1):
        item = dict(row)
        item["order"] = index
        rows.append(item)
    return rows


def save_ui_settings(path, rows):
    """Write the UI settings for one runner."""
    payload = {
        "scripts": [
            {
                "basename": row["basename"],
                "title": row["title"],
                "order": int(row["order"]),
                "visible": bool(row["visible"]),
            }
            for row in rows
        ]
    }
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")


def script_readme_path(basename):
    """Path of the readme the Show readme button displays."""
    return os.path.join(SCRIPT_DOCS_DIR, "{}.md".format(basename))


def read_script_readme(basename):
    """Return the script readme text, or a short note when the file is missing."""
    path = script_readme_path(basename)
    if not os.path.isfile(path):
        return "No readme file was found for this script.\n\nExpected:\n{}".format(path)
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def show_script_readme(parent, basename, title):
    """Open a scrollable window with this script's readme."""
    path = script_readme_path(basename)
    window = tk.Toplevel(parent)
    window.title("Readme — {}".format(title or basename))
    window.geometry("860x600")
    window.minsize(480, 320)
    window.transient(parent.winfo_toplevel())
    frame = ttk.Frame(window, padding=8)
    frame.pack(fill="both", expand=True)
    text = tk.Text(frame, wrap="word")
    scroll = ttk.Scrollbar(frame, command=text.yview)
    text.configure(yscrollcommand=scroll.set)
    text.insert("1.0", read_script_readme(basename))
    text.configure(state="disabled")
    text.pack(side="left", fill="both", expand=True)
    scroll.pack(side="right", fill="y")
    ttk.Label(window, text=path).pack(anchor="w", padx=8, pady=(0, 4))
    ttk.Button(window, text="Close", command=window.destroy).pack(
        anchor="e", padx=8, pady=(0, 8)
    )
    window.focus_set()
