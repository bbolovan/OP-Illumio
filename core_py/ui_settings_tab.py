"""Settings page for which scripts a runner shows, and in what order."""

import tkinter as tk
from tkinter import ttk

from core_py.pce_config_tab import CONFIG_TAB_NAME

SETTINGS_TAB_NAME = "UI settings"


class UiSettingsTab(ttk.Frame):
    """List every discovered script. Run and Schedule stay disabled here."""

    is_config_page = True

    def __init__(self, parent, rows, settings_path, on_save):
        super().__init__(parent, padding=8)
        self._on_save = on_save
        self.settings_path = settings_path
        self._rows = []
        self._syncing = False
        self.status_var = tk.StringVar(value="")
        self._build(rows)

    def _build(self, rows):
        intro = ttk.Frame(self)
        intro.pack(fill="x", pady=(0, 8))
        ttk.Label(
            intro,
            text=(
                "Choose which scripts appear in the page menu, the title on each "
                "page, and the script order. OP Illumio - Dashboard stays first. "
                "Config stays in the menu. UI settings stays last. "
                "Order 1 is the first script."
            ),
            wraplength=860,
            justify="left",
        ).pack(anchor="w")
        ttk.Label(
            intro,
            text="Saved in {}".format(self.settings_path),
            wraplength=860,
        ).pack(anchor="w", pady=(4, 0))
        actions = ttk.Frame(self)
        actions.pack(fill="x", pady=(0, 8))
        ttk.Button(actions, text="Save settings", command=self._save).pack(side="left")
        ttk.Label(actions, textvariable=self.status_var).pack(side="left", padx=(12, 0))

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
        self._fill(rows)

    def _fill(self, rows):
        for child in self.table.winfo_children():
            child.destroy()
        headers = ("Show", "Order", "Tab title", "Script")
        for column, text in enumerate(headers):
            ttk.Label(self.table, text=text, font=("", 10, "bold")).grid(
                row=0, column=column, sticky="w", padx=(0, 12), pady=(0, 6)
            )
        orders = [str(index) for index in range(1, len(rows) + 1)]
        self._rows = []
        for index, row in enumerate(sorted(rows, key=lambda item: item["order"]), start=1):
            visible = tk.BooleanVar(value=bool(row["visible"]))
            order = tk.StringVar(value=str(row["order"]))
            title = tk.StringVar(value=row["title"])
            ttk.Checkbutton(self.table, variable=visible).grid(
                row=index, column=0, sticky="w", pady=2
            )
            combo = ttk.Combobox(
                self.table,
                textvariable=order,
                values=orders,
                state="readonly",
                width=4,
            )
            combo.grid(row=index, column=1, sticky="w", padx=(0, 12), pady=2)
            combo.bind(
                "<<ComboboxSelected>>",
                lambda _event, name=row["basename"]: self._swap_order(name),
            )
            ttk.Entry(self.table, textvariable=title, width=32).grid(
                row=index, column=2, sticky="ew", padx=(0, 12), pady=2
            )
            item_name = (
                "PCE config"
                if row["basename"] == CONFIG_TAB_NAME
                else row["basename"]
            )
            ttk.Label(self.table, text=item_name).grid(
                row=index, column=3, sticky="w", pady=2
            )
            self._rows.append(
                {
                    "basename": row["basename"],
                    "visible": visible,
                    "order": order,
                    "title": title,
                }
            )
        self.table.columnconfigure(2, weight=1)

    def collect(self):
        """Current form values, ordered 1..N."""
        rows = []
        for row in self._rows:
            title = row["title"].get().strip() or row["basename"]
            try:
                order = int(row["order"].get())
            except ValueError:
                order = len(rows) + 1
            rows.append(
                {
                    "basename": row["basename"],
                    "title": title,
                    "order": order,
                    "visible": bool(row["visible"].get()),
                }
            )
        rows.sort(key=lambda item: (item["order"], item["basename"].casefold()))
        for index, row in enumerate(rows, start=1):
            row["order"] = index
        return rows

    def _swap_order(self, basename):
        """Keep order numbers unique by swapping with the row that had the new number."""
        if self._syncing:
            return
        chosen_row = next(row for row in self._rows if row["basename"] == basename)
        try:
            chosen = int(chosen_row["order"].get())
        except ValueError:
            return
        other = next(
            (
                row
                for row in self._rows
                if row["basename"] != basename and row["order"].get() == str(chosen)
            ),
            None,
        )
        if other is None:
            return
        # This row already shows ``chosen``. The other row still has that
        # number, so one value in 1..N is missing: the order this row left.
        taken = [
            int(row["order"].get())
            for row in self._rows
            if row["basename"] != basename
        ]
        missing = set(range(1, len(self._rows) + 1)) - set(taken) - {chosen}
        if not missing:
            return
        self._syncing = True
        try:
            other["order"].set(str(missing.pop()))
        finally:
            self._syncing = False

    def _save(self):
        rows = self.collect()
        self._on_save(rows)
        self.status_var.set("Saved. Tabs updated.")

    def reload(self, rows):
        """Replace the form after a save so the order column matches the file."""
        self._syncing = True
        try:
            self._fill(rows)
        finally:
            self._syncing = False
