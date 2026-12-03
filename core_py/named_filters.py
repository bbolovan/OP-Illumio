"""Named filter snapshots for the script-runner UIs (and CLI --save/--load).

Each driver stores JSON under ``results/<script>/filters/``. Version 2
payloads capture every form field so a tab like Async Traffic Report can
reload its query. Version 1 Endpoint Corporate Subnets files (include-list,
Infoblox IPAM path, plus subnet rules) still load.
"""

import json
import os
import re

from core_py.functions import get_results_dir

FILTER_PAYLOAD_VERSION = 2
# CLI dests and shared timeout fields are not stored in a named filter.
SKIP_FILTER_DESTS = frozenset(
    {
        "save_filter",
        "load_filter",
        "sync_timeout",
        "async_timeout",
        "download_timeout",
    }
)


def filter_slug(name):
    slug = re.sub(r"[^a-zA-Z0-9]+", "_", (name or "").strip()).strip("_").lower()
    return (slug or "filter")[:80]


def filters_dir_for_script(script_file):
    """Return ``results/<script>/filters/``, creating it if needed."""
    path = os.path.join(get_results_dir(script_file), "filters")
    os.makedirs(path, exist_ok=True)
    return path


def read_filter_file(path):
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("filter file is not a JSON object: {}".format(path))
    return data


def list_named_filters(filters_dir):
    """Return ``[{name, path, payload}, ...]`` sorted by display name."""
    items = []
    if not os.path.isdir(filters_dir):
        return items
    for filename in sorted(os.listdir(filters_dir)):
        if not filename.endswith(".json"):
            continue
        path = os.path.join(filters_dir, filename)
        if not os.path.isfile(path):
            continue
        try:
            payload = read_filter_file(path)
        except (OSError, ValueError, json.JSONDecodeError):
            continue
        display = (payload.get("name") or "").strip() or os.path.splitext(filename)[0]
        items.append({"name": display, "path": path, "payload": payload})
    items.sort(key=lambda item: item["name"].lower())
    return items


def save_named_filter(filters_dir, name, payload):
    """Write ``payload`` under ``filters_dir`` using ``name``. Return the path."""
    name = (name or "").strip()
    if not name:
        raise ValueError("filter name is empty")
    data = dict(payload or {})
    data["name"] = name
    data.setdefault("version", FILTER_PAYLOAD_VERSION)
    os.makedirs(filters_dir, exist_ok=True)
    slug = filter_slug(name)
    path = os.path.join(filters_dir, "{}.json".format(slug))
    if os.path.isfile(path):
        try:
            existing = read_filter_file(path)
        except (OSError, ValueError, json.JSONDecodeError):
            existing = {}
        existing_name = (existing.get("name") or "").strip()
        if existing_name.lower() != name.lower():
            index = 2
            while True:
                candidate = os.path.join(
                    filters_dir, "{}_{}.json".format(slug, index)
                )
                if not os.path.isfile(candidate):
                    path = candidate
                    break
                index += 1
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
        handle.write("\n")
    return path


def load_named_filter(filters_dir, name):
    """Return a saved filter payload, or ``None`` if ``name`` is unknown."""
    raw = (name or "").strip()
    if not raw:
        return None
    if os.path.isfile(raw):
        return read_filter_file(raw)
    want_name = raw.lower()
    want_slug = filter_slug(raw)
    for item in list_named_filters(filters_dir):
        if item["name"].lower() == want_name:
            return item["payload"]
        base = os.path.splitext(os.path.basename(item["path"]))[0]
        if base.lower() in (want_slug, want_name):
            return item["payload"]
    return None


def spec_has_form_fields(spec, skip_dests=SKIP_FILTER_DESTS):
    """True when the argparse spec has at least one user-facing form field."""
    skip = skip_dests or ()
    for group in (spec or {}).get("groups") or []:
        for field in group.get("fields") or []:
            dest = field.get("dest") or ""
            if dest and dest not in skip:
                return True
    return False


def collect_form_snapshot(fields_state, skip_dests=SKIP_FILTER_DESTS):
    """Serialize the current UI field widgets into a JSON-safe dict."""
    skip = skip_dests or ()
    fields = {}
    for field, state in fields_state or []:
        dest = field.get("dest") or ""
        if not dest or dest in skip:
            continue
        if field.get("store_true"):
            fields[dest] = {"kind": "bool", "value": bool(state.get())}
            continue
        if field.get("nargs") == "?" and isinstance(state, tuple) and len(state) == 2:
            enabled, extra = state
            fields[dest] = {
                "kind": "optional",
                "enabled": bool(enabled.get()),
                "value": extra.get().strip() if hasattr(extra, "get") else "",
            }
            continue
        if isinstance(state, tuple) and state and state[0] == "append":
            widget = state[1]
            text = widget.get("1.0", "end").strip() if hasattr(widget, "get") else ""
            fields[dest] = {"kind": "append", "value": text}
            continue
        if isinstance(state, tuple) and state and state[0] == "subnet_modifier":
            fields[dest] = {
                "kind": "pair",
                "initial": state[1].get().strip() if hasattr(state[1], "get") else "",
                "calculated": state[2].get().strip() if hasattr(state[2], "get") else "",
            }
            continue
        if hasattr(state, "get"):
            fields[dest] = {"kind": "str", "value": state.get()}
    return fields


def _reset_field(field, state):
    default = field.get("default")
    if field.get("store_true"):
        state.set(bool(default))
        return
    if field.get("nargs") == "?" and isinstance(state, tuple) and len(state) == 2:
        state[0].set(False)
        state[1].set("")
        return
    if isinstance(state, tuple) and state and state[0] == "append":
        widget = state[1]
        if hasattr(widget, "delete"):
            widget.delete("1.0", "end")
        return
    if isinstance(state, tuple) and state and state[0] == "subnet_modifier":
        state[1].set("")
        state[2].set("")
        return
    if hasattr(state, "set"):
        if default not in (None, False, []) and not field.get("store_true"):
            state.set(str(default))
        else:
            state.set("")


def _apply_item(field, state, item):
    kind = (item or {}).get("kind")
    if field.get("store_true"):
        state.set(bool((item or {}).get("value")))
        return
    if field.get("nargs") == "?" and isinstance(state, tuple) and len(state) == 2:
        state[0].set(bool((item or {}).get("enabled")))
        state[1].set(str((item or {}).get("value") or ""))
        return
    if isinstance(state, tuple) and state and state[0] == "append":
        widget = state[1]
        text = (item or {}).get("value") or ""
        if hasattr(widget, "delete"):
            widget.delete("1.0", "end")
        if hasattr(widget, "insert"):
            widget.insert("1.0", text)
        return
    if isinstance(state, tuple) and state and state[0] == "subnet_modifier":
        if kind == "pair":
            state[1].set(str((item or {}).get("initial") or ""))
            state[2].set(str((item or {}).get("calculated") or ""))
        return
    if hasattr(state, "set"):
        value = (item or {}).get("value")
        state.set("" if value is None else str(value))


def apply_form_snapshot(fields_state, payload):
    """Restore widgets from a version-2 ``fields`` snapshot.

    Destinations missing from the snapshot are reset to their argparse
    default so a load fully replaces the previous form.
    """
    fields = (payload or {}).get("fields") or {}
    skip = SKIP_FILTER_DESTS
    for field, state in fields_state or []:
        dest = field.get("dest") or ""
        if not dest or dest in skip:
            continue
        item = fields.get(dest)
        if item is None:
            _reset_field(field, state)
        else:
            _apply_item(field, state, item)


def _set_pair_state(state, pair):
    if not (isinstance(state, tuple) and state and state[0] == "subnet_modifier"):
        return
    if pair and len(pair) >= 2:
        state[1].set(str(pair[0]))
        state[2].set(str(pair[1]))
    else:
        state[1].set("")
        state[2].set("")


def apply_legacy_endpoint_payload(fields_state, payload):
    """Apply a version-1 Endpoint Corporate Subnets filter (no ``fields``)."""
    include = (payload.get("include_list") or "") if payload else ""
    ipam = (payload.get("infoblox_ipam") or "") if payload else ""
    mask = payload.get("splittable_subnet_mask") if payload else None
    gt_pair = payload.get("subnet_gt") if payload else None
    lte_pair = payload.get("subnet_lte") if payload else None
    by_slot = {}
    for item in (payload or {}).get("subnet_modifiers") or []:
        try:
            by_slot[int(item["slot"])] = item
        except (KeyError, TypeError, ValueError):
            continue
    for field, state in fields_state or []:
        dest = field.get("dest") or ""
        if dest == "include_list" and hasattr(state, "set"):
            state.set(include)
        elif dest == "infoblox_ipam" and hasattr(state, "set"):
            state.set(ipam)
        elif dest == "splittable_subnet_mask" and hasattr(state, "set"):
            if mask is None or str(mask).strip() == "":
                default = field.get("default")
                state.set("" if default in (None, False, []) else str(default))
            else:
                state.set(str(mask))
        elif dest == "subnet_gt":
            _set_pair_state(state, gt_pair)
        elif dest == "subnet_lte":
            _set_pair_state(state, lte_pair)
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


def apply_named_filter_payload(fields_state, payload):
    """Load either a v2 form snapshot or a v1 Endpoint payload."""
    if payload and payload.get("fields"):
        apply_form_snapshot(fields_state, payload)
        return
    apply_legacy_endpoint_payload(fields_state, payload)


def _pair_list(item):
    if not item or item.get("kind") != "pair":
        return None
    initial = (item.get("initial") or "").strip()
    calculated = (item.get("calculated") or "").strip()
    if not initial or not calculated:
        return None
    try:
        return [int(initial), int(calculated)]
    except (TypeError, ValueError):
        return [initial, calculated]


def legacy_endpoint_keys(snapshot):
    """v1 keys so Endpoint CLI ``--load-filter`` still understands UI saves."""
    include = ((snapshot.get("include_list") or {}).get("value") or "").strip()
    if include:
        include = os.path.abspath(include)
    else:
        include = None
    ipam = ((snapshot.get("infoblox_ipam") or {}).get("value") or "").strip()
    if ipam:
        ipam = os.path.abspath(ipam)
    else:
        ipam = None
    modifiers = []
    for dest, item in (snapshot or {}).items():
        if not dest.startswith("subnet_modifier_"):
            continue
        pair = _pair_list(item)
        if not pair:
            continue
        try:
            slot = int(dest.rsplit("_", 1)[-1])
        except ValueError:
            continue
        modifiers.append(
            {
                "slot": slot,
                "initial": pair[0],
                "calculated": pair[1],
            }
        )
    modifiers.sort(key=lambda row: row["slot"])
    has_endpoint = (
        include is not None
        or ipam is not None
        or "subnet_gt" in snapshot
        or "subnet_lte" in snapshot
        or "splittable_subnet_mask" in snapshot
        or bool(modifiers)
    )
    if not has_endpoint:
        return {}
    mask_item = snapshot.get("splittable_subnet_mask") or {}
    mask_raw = (mask_item.get("value") or "").strip()
    mask = None
    if mask_raw:
        try:
            mask = int(mask_raw)
        except (TypeError, ValueError):
            mask = mask_raw
    return {
        "include_list": include,
        "infoblox_ipam": ipam,
        "splittable_subnet_mask": mask,
        "subnet_gt": _pair_list(snapshot.get("subnet_gt")),
        "subnet_lte": _pair_list(snapshot.get("subnet_lte")),
        "subnet_modifiers": modifiers,
    }


def make_filter_payload(name, script_basename, snapshot):
    payload = {
        "version": FILTER_PAYLOAD_VERSION,
        "name": (name or "").strip(),
        "script": script_basename or "",
        "fields": snapshot or {},
    }
    payload.update(legacy_endpoint_keys(snapshot or {}))
    return payload


class NamedFilterBarMixin(object):
    """Load / Save bar that stores the current tab's form as a named filter."""

    def _init_named_filters(self):
        self.filter_choice = None
        self.filter_name_var = None
        self.filter_combo = None
        self._filter_items = []

    def _filters_dir(self):
        script = getattr(self, "script", None) or {}
        path = script.get("path") or ""
        return filters_dir_for_script(path)

    def _add_named_filter_bar(self):
        import tkinter as tk
        from tkinter import ttk

        bar = ttk.LabelFrame(self, text="Saved filters")
        bar.pack(fill="x", pady=(0, 8))
        load_row = ttk.Frame(bar)
        load_row.pack(fill="x", padx=6, pady=(4, 2))
        ttk.Label(load_row, text="Load:").pack(side="left")
        self.filter_choice = tk.StringVar()
        self.filter_combo = ttk.Combobox(
            load_row,
            textvariable=self.filter_choice,
            state="readonly",
            width=42,
        )
        self.filter_combo.pack(side="left", fill="x", expand=True, padx=(6, 6))
        ttk.Button(load_row, text="Load", command=self._load_named_filter).pack(
            side="left"
        )
        save_row = ttk.Frame(bar)
        save_row.pack(fill="x", padx=6, pady=(2, 6))
        ttk.Label(save_row, text="Name:").pack(side="left")
        self.filter_name_var = tk.StringVar()
        ttk.Entry(save_row, textvariable=self.filter_name_var, width=42).pack(
            side="left", fill="x", expand=True, padx=(6, 6)
        )
        ttk.Button(save_row, text="Save", command=self._save_named_filter).pack(
            side="left"
        )
        self._refresh_filter_combo()

    def _refresh_filter_combo(self):
        if self.filter_combo is None:
            return
        try:
            items = list_named_filters(self._filters_dir())
        except Exception:
            items = []
        self._filter_items = items
        names = [item["name"] for item in items]
        self.filter_combo.configure(values=names)
        current = (self.filter_choice.get() if self.filter_choice else "").strip()
        if current and current not in names:
            self.filter_choice.set("")

    def _selected_filter_payload(self):
        name = (self.filter_choice.get() if self.filter_choice else "").strip()
        if not name:
            return None
        for item in self._filter_items:
            if item["name"] == name:
                return item["payload"]
        return None

    def _load_named_filter(self):
        from tkinter import messagebox

        payload = self._selected_filter_payload()
        if payload is None:
            messagebox.showerror(
                "Saved filter",
                "Choose a saved filter first.",
                parent=self.winfo_toplevel(),
            )
            return
        apply_named_filter_payload(self.fields_state, payload)
        if self.filter_name_var is not None:
            self.filter_name_var.set(payload.get("name") or "")
        app = getattr(self, "app", None)
        if app is not None and hasattr(app, "refresh_command"):
            app.refresh_command()

    def _save_named_filter(self):
        from tkinter import messagebox

        name = (
            self.filter_name_var.get().strip() if self.filter_name_var else ""
        )
        if not name:
            messagebox.showerror(
                "Saved filter",
                "Give this filter a descriptive name.",
                parent=self.winfo_toplevel(),
            )
            return
        errors = []
        checker = getattr(self, "parameter_errors", None)
        if callable(checker):
            errors = list(checker() or [])
        if errors:
            messagebox.showerror(
                "Saved filter",
                "Fix the settings before saving:\n\n{}".format("\n".join(errors)),
                parent=self.winfo_toplevel(),
            )
            return
        existing_names = {item["name"].lower() for item in self._filter_items}
        if name.lower() in existing_names:
            if not messagebox.askyesno(
                "Overwrite filter",
                "A filter named {!r} already exists. Overwrite it?".format(name),
                parent=self.winfo_toplevel(),
            ):
                return
        script = getattr(self, "script", None) or {}
        snapshot = collect_form_snapshot(self.fields_state)
        payload = make_filter_payload(name, script.get("basename") or "", snapshot)
        try:
            path = save_named_filter(self._filters_dir(), name, payload)
        except (OSError, ValueError) as exc:
            messagebox.showerror(
                "Saved filter",
                str(exc),
                parent=self.winfo_toplevel(),
            )
            return
        self._refresh_filter_combo()
        if self.filter_choice is not None:
            self.filter_choice.set(name)
        messagebox.showinfo(
            "Saved filter",
            "Saved {!r}\n{}".format(name, path),
            parent=self.winfo_toplevel(),
        )
