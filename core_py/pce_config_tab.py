"""Config tab for the read-only and admin PCE accounts.

The read-only account is written to ``config_readonly/config_readonly.cfg``.
The admin account is optional. When its username and password are filled in,
they are written to ``config_admin/config_admin.cfg``. Leaving them empty
does not create or change that file.
"""

import tkinter as tk
from tkinter import messagebox, ttk

from core_py.create_config_file import (
    DEFAULT_API_VERSION,
    DEFAULT_PCE_PORT,
    build_authenticate_url,
    build_pce_fqdn,
    normalize_org_id,
    split_pce_fqdn,
)
from core_py.functions import load_pce_config_form, write_pce_config

CONFIG_TAB_NAME = "Config"


class PceConfigTab(ttk.Frame):
    """Form that creates or updates one PCE config file."""

    is_config_page = True

    def __init__(
        self,
        parent,
        config_file,
        heading,
        intro,
        service_account_default=False,
        seed_file=None,
        admin_config_file=None,
    ):
        super().__init__(parent)
        self.config_file = config_file
        self.heading = heading
        self.intro = intro
        self.service_account_default = bool(service_account_default)
        self.seed_file = seed_file
        self.admin_config_file = admin_config_file
        self._scheme = "https"
        self._ssl_verify = False
        self._has_credentials = False
        self._has_admin_credentials = False
        self.app = None

        self.host_var = tk.StringVar()
        self.port_var = tk.StringVar(value=DEFAULT_PCE_PORT)
        self.api_var = tk.StringVar(value=DEFAULT_API_VERSION)
        self.org_var = tk.StringVar()
        self.service_var = tk.BooleanVar(value=self.service_account_default)
        self.proxy_var = tk.BooleanVar(value=False)
        self.proxy_url_var = tk.StringVar()
        self.proxy_port_var = tk.StringVar()
        self.username_var = tk.StringVar()
        self.password_var = tk.StringVar()
        self.confirm_var = tk.StringVar()
        self.replace_var = tk.BooleanVar(value=True)
        self.admin_service_var = tk.BooleanVar(value=True)
        self.admin_username_var = tk.StringVar()
        self.admin_password_var = tk.StringVar()
        self.admin_confirm_var = tk.StringVar()
        self.status_var = tk.StringVar()

        self.canvas = tk.Canvas(self, highlightthickness=0, borderwidth=0, height=120)
        self.vsb = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.inner = ttk.Frame(self.canvas, padding=(12, 10, 12, 12))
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

        self._build()
        self.proxy_var.trace_add("write", lambda *_a: self._sync_proxy_state())
        self.replace_var.trace_add("write", lambda *_a: self._sync_credential_state())
        self.reload()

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

    def _build(self):
        body = self.inner
        body.columnconfigure(1, weight=1)

        ttk.Label(body, text=self.heading, font=("", 13, "bold")).grid(
            row=0, column=0, columnspan=2, sticky="w"
        )
        ttk.Label(body, text=self.intro, wraplength=720, justify="left").grid(
            row=1, column=0, columnspan=2, sticky="w", pady=(4, 8)
        )
        ttk.Label(body, textvariable=self.status_var, wraplength=720, justify="left").grid(
            row=2, column=0, columnspan=2, sticky="w", pady=(0, 10)
        )

        pce = ttk.LabelFrame(body, text="PCE", padding=(10, 8, 10, 10))
        pce.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(0, 8))
        pce.columnconfigure(1, weight=1)
        self.host_entry = self._labeled_entry(pce, 0, "PCE FQDN", self.host_var)
        self.port_entry = self._labeled_entry(pce, 1, "PCE port", self.port_var, width=12)
        self.api_entry = self._labeled_entry(pce, 2, "API version", self.api_var)
        self.org_entry = self._labeled_entry(
            pce, 3, "Org ID", self.org_var
        )
        ttk.Checkbutton(
            pce,
            text="Service account (API key)",
            variable=self.service_var,
        ).grid(row=4, column=1, sticky="w", pady=(6, 0))

        proxy = ttk.LabelFrame(body, text="HTTP proxy", padding=(10, 8, 10, 10))
        proxy.grid(row=4, column=0, columnspan=2, sticky="ew", pady=(0, 8))
        proxy.columnconfigure(1, weight=1)
        ttk.Checkbutton(
            proxy,
            text="Route traffic through an HTTP proxy",
            variable=self.proxy_var,
        ).grid(row=0, column=0, columnspan=2, sticky="w")
        self.proxy_url_entry = self._labeled_entry(proxy, 1, "Proxy URL", self.proxy_url_var)
        self.proxy_port_entry = self._labeled_entry(
            proxy, 2, "Proxy port", self.proxy_port_var, width=12
        )

        creds = ttk.LabelFrame(body, text="Read-only account", padding=(10, 8, 10, 10))
        creds.grid(row=5, column=0, columnspan=2, sticky="ew", pady=(0, 8))
        creds.columnconfigure(1, weight=1)
        self.replace_check = ttk.Checkbutton(
            creds,
            text="Replace saved username and password",
            variable=self.replace_var,
        )
        self.replace_check.grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 4))
        self.username_entry = self._labeled_entry(creds, 1, "Username", self.username_var)
        self.password_entry = self._labeled_entry(
            creds, 2, "Password", self.password_var, show="*"
        )
        self.confirm_entry = self._labeled_entry(
            creds, 3, "Confirm password", self.confirm_var, show="*"
        )
        ttk.Label(
            creds,
            text="The password is stored encrypted and is not shown again.",
            wraplength=640,
        ).grid(row=4, column=0, columnspan=2, sticky="w", pady=(6, 0))

        next_row = 6
        if self.admin_config_file:
            self._build_admin_section(body, next_row)
            next_row += 1

        buttons = ttk.Frame(body)
        buttons.grid(row=next_row, column=0, columnspan=2, sticky="w", pady=(4, 0))
        ttk.Button(buttons, text="Save config", command=self.save).pack(side="left")
        ttk.Button(buttons, text="Reload", command=self.reload).pack(
            side="left", padx=(8, 0)
        )

    def _build_admin_section(self, body, row):
        admin = ttk.LabelFrame(body, text="Admin account", padding=(10, 8, 10, 10))
        admin.grid(row=row, column=0, columnspan=2, sticky="ew", pady=(0, 8))
        admin.columnconfigure(1, weight=1)
        ttk.Label(
            admin,
            text=(
                "Optional. Leave the username and password empty and no admin "
                "config file is written. When both are filled in, they are "
                "saved to config_admin/config_admin.cfg for scripts that "
                "change the PCE. A saved admin password is not shown again. "
                "Enter it again to replace the saved account."
            ),
            wraplength=640,
            justify="left",
        ).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 4))
        ttk.Checkbutton(
            admin,
            text="Service account (API key)",
            variable=self.admin_service_var,
        ).grid(row=1, column=1, sticky="w", pady=(0, 4))
        self._labeled_entry(admin, 2, "Username", self.admin_username_var)
        self._labeled_entry(
            admin, 3, "Password", self.admin_password_var, show="*"
        )
        self._labeled_entry(
            admin, 4, "Confirm password", self.admin_confirm_var, show="*"
        )

    def _labeled_entry(self, parent, row, label, var, show=None, width=48):
        ttk.Label(parent, text=label).grid(
            row=row, column=0, sticky="w", padx=(0, 10), pady=3
        )
        entry = ttk.Entry(parent, textvariable=var, width=width, show=show)
        entry.grid(row=row, column=1, sticky="ew", pady=3)
        return entry

    def _set_entry_state(self, entry, enabled):
        entry.configure(state="normal" if enabled else "disabled")

    def _sync_proxy_state(self):
        enabled = bool(self.proxy_var.get())
        self._set_entry_state(self.proxy_url_entry, enabled)
        self._set_entry_state(self.proxy_port_entry, enabled)

    def _sync_credential_state(self):
        replacing = bool(self.replace_var.get()) or not self._has_credentials
        if self._has_credentials and not replacing:
            self.username_var.set("")
            self.password_var.set("")
            self.confirm_var.set("")
        self._set_entry_state(self.username_entry, replacing)
        self._set_entry_state(self.password_entry, replacing)
        self._set_entry_state(self.confirm_entry, replacing)
        if self._has_credentials:
            self.replace_check.configure(state="normal")
        else:
            self.replace_check.configure(state="disabled")

    def _announce(self, text):
        app = getattr(self, "app", None)
        if app is not None and hasattr(app, "append_output"):
            app.append_output(text if text.endswith("\n") else text + "\n")

    def reload(self):
        data = load_pce_config_form(self.config_file)
        seeded = False
        if not data["exists"] and self.seed_file:
            seed = load_pce_config_form(self.seed_file)
            if seed["exists"]:
                for key in ("pce_fqdn", "pce_port", "api_version", "org_id"):
                    if seed.get(key):
                        data[key] = seed[key]
                data["service_account"] = self.service_account_default
                seeded = True
        self._ssl_verify = bool(data.get("ssl_verify"))
        scheme, host = split_pce_fqdn(data.get("pce_fqdn") or "")
        self._scheme = scheme or "https"
        self.host_var.set(host)
        self.port_var.set(data.get("pce_port") or DEFAULT_PCE_PORT)
        self.api_var.set(data.get("api_version") or DEFAULT_API_VERSION)
        self.org_var.set(data.get("org_id") or "")
        if data["exists"]:
            self.service_var.set(bool(data.get("service_account")))
        else:
            self.service_var.set(self.service_account_default)
        self.proxy_var.set(bool(data.get("http_proxy")))
        self.proxy_url_var.set(data.get("proxy_url") or "")
        self.proxy_port_var.set(data.get("proxy_port") or "")
        self._has_credentials = bool(data.get("has_credentials"))
        self.username_var.set("")
        self.password_var.set("")
        self.confirm_var.set("")
        self.replace_var.set(not self._has_credentials)
        self._load_admin_form()
        if data["exists"] and self._has_credentials:
            status = (
                "Saved config: {}. Credentials are saved. "
                "PCE settings can be updated without changing the password.".format(
                    data["path"]
                )
            )
        elif data["exists"]:
            status = (
                "Config file exists but has no credentials yet: {}".format(data["path"])
            )
        elif seeded:
            status = (
                "No file at {} yet. PCE host, port, API version, and org id "
                "were filled from {}. Enter the account for this file and save.".format(
                    self.config_file, self.seed_file
                )
            )
        else:
            status = (
                "No config file yet. Fill in the fields and save to create {}.".format(
                    self.config_file
                )
            )
        self.status_var.set(status + self._admin_status_suffix())
        self._sync_proxy_state()
        self._sync_credential_state()

    def _load_admin_form(self):
        """Clear the admin password boxes and remember whether a file exists."""
        self.admin_username_var.set("")
        self.admin_password_var.set("")
        self.admin_confirm_var.set("")
        self._has_admin_credentials = False
        if not self.admin_config_file:
            return
        data = load_pce_config_form(self.admin_config_file)
        self._has_admin_credentials = bool(data.get("exists") and data.get("has_credentials"))
        if data.get("exists"):
            self.admin_service_var.set(bool(data.get("service_account")))
        else:
            self.admin_service_var.set(True)

    def _admin_status_suffix(self):
        if not self.admin_config_file:
            return ""
        if self._has_admin_credentials:
            return (
                " Admin config is saved at {}. Leave the admin fields empty "
                "to keep it.".format(self.admin_config_file)
            )
        return " No admin config yet. Leave the admin fields empty to skip it."

    def _validated(self):
        raw_host = self.host_var.get().strip()
        if not raw_host:
            return None, "Enter the PCE FQDN."
        scheme, host = split_pce_fqdn(raw_host)
        if not host:
            return None, "Could not read a hostname from {!r}.".format(raw_host)
        if "://" not in raw_host:
            scheme = self._scheme or scheme
        port = self.port_var.get().strip()
        api_version = self.api_var.get().strip()
        org_id = normalize_org_id(self.org_var.get())
        if not port:
            return None, "Enter the PCE port."
        if not api_version:
            return None, "Enter the API version."
        if not org_id:
            return None, "Enter the org id (for example 1 or orgs/1)."
        http_proxy = bool(self.proxy_var.get())
        proxy_url = self.proxy_url_var.get().strip()
        proxy_port = self.proxy_port_var.get().strip()
        if http_proxy and (not proxy_url or not proxy_port):
            return None, "Enter the proxy URL and port, or turn the proxy off."
        replace = bool(self.replace_var.get()) or not self._has_credentials
        username = self.username_var.get().strip()
        password = self.password_var.get()
        confirm = self.confirm_var.get()
        if replace:
            if not username:
                return None, "Enter the username."
            if not password:
                return None, "Enter the password."
            if password != confirm:
                return None, "Password and confirmation do not match."
        admin, admin_error = self._validated_admin()
        if admin_error:
            return None, admin_error
        values = {
            "scheme": scheme,
            "host": host,
            "port": port,
            "api_version": api_version,
            "org_id": org_id,
            "http_proxy": http_proxy,
            "proxy_url": proxy_url,
            "proxy_port": proxy_port,
            "replace": replace,
            "username": username if replace else None,
            "password": password if replace else None,
            "service_account": bool(self.service_var.get()),
            "admin": admin,
        }
        return values, None

    def _validated_admin(self):
        """Return ``(account or None, error)``.

        An empty admin username and password means the admin file is not
        written. A username without a password, or the reverse, is an error.
        """
        if not self.admin_config_file:
            return None, None
        username = self.admin_username_var.get().strip()
        password = self.admin_password_var.get()
        confirm = self.admin_confirm_var.get()
        if not username and not password and not confirm:
            return None, None
        if not username or not password:
            return None, (
                "Enter the admin username and password, or leave both empty "
                "to skip the admin config."
            )
        if password != confirm:
            return None, "Admin password and confirmation do not match."
        return {
            "username": username,
            "password": password,
            "service_account": bool(self.admin_service_var.get()),
        }, None

    def save(self):
        values, error = self._validated()
        if error:
            messagebox.showerror("Config", error, parent=self.winfo_toplevel())
            return
        pce_fqdn = build_pce_fqdn(values["scheme"], values["host"])
        authenticate_url = build_authenticate_url(
            values["scheme"], values["host"], values["port"], values["api_version"]
        )
        try:
            path = write_pce_config(
                authenticate_url,
                self._ssl_verify,
                pce_fqdn,
                values["port"],
                values["api_version"],
                values["org_id"],
                values["service_account"],
                http_proxy=values["http_proxy"],
                proxy_url=values["proxy_url"],
                proxy_port=values["proxy_port"],
                config_file=self.config_file,
                username=values["username"],
                password=values["password"],
                replace_credentials=values["replace"],
            )
        except OSError as exc:
            messagebox.showerror(
                "Config",
                "Could not write {}: {}".format(self.config_file, exc),
                parent=self.winfo_toplevel(),
            )
            return
        admin = values.get("admin")
        admin_path = None
        if admin:
            try:
                admin_path = write_pce_config(
                    authenticate_url,
                    self._ssl_verify,
                    pce_fqdn,
                    values["port"],
                    values["api_version"],
                    values["org_id"],
                    admin["service_account"],
                    http_proxy=values["http_proxy"],
                    proxy_url=values["proxy_url"],
                    proxy_port=values["proxy_port"],
                    config_file=self.admin_config_file,
                    username=admin["username"],
                    password=admin["password"],
                    replace_credentials=True,
                )
            except OSError as exc:
                messagebox.showerror(
                    "Config",
                    "The read-only config was saved, but the admin config "
                    "could not be written to {}: {}".format(
                        self.admin_config_file, exc
                    ),
                    parent=self.winfo_toplevel(),
                )
                self._scheme = values["scheme"]
                self.reload()
                self._announce("Config saved: {}".format(path))
                return
        self._scheme = values["scheme"]
        self.reload()
        self._announce("Config saved: {}".format(path))
        if admin_path:
            self._announce("Admin config saved: {}".format(admin_path))
        elif self.admin_config_file and not self._has_admin_credentials:
            self._announce(
                "Admin account was left empty. No admin config was written."
            )
        elif self.admin_config_file:
            self._announce(
                "Admin account was left empty. Existing admin config was not changed."
            )


class DualPceConfigTab(ttk.Frame):
    """Config page with a Read-only tab and an Admin tab."""

    is_config_page = True

    def __init__(self, parent, readonly_file, admin_file):
        super().__init__(parent)
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=4, pady=4)
        self.readonly_tab = PceConfigTab(
            self.notebook,
            config_file=readonly_file,
            heading="Read-only PCE config",
            intro=(
                "Reporting scripts in this window read "
                "config_readonly/config_readonly.cfg. Use a read-only PCE account."
            ),
            service_account_default=False,
        )
        self.admin_tab = PceConfigTab(
            self.notebook,
            config_file=admin_file,
            heading="Admin PCE config",
            intro=(
                "Save this account in config_admin/config_admin.cfg for later "
                "scripts that change the PCE. It is separate from the read-only "
                "account. Leave this tab unsaved and that file is not created."
            ),
            service_account_default=True,
            seed_file=readonly_file,
        )
        self.notebook.add(self.readonly_tab, text="Read-only")
        self.notebook.add(self.admin_tab, text="Admin")

    @property
    def app(self):
        return getattr(self.readonly_tab, "app", None)

    @app.setter
    def app(self, value):
        self.readonly_tab.app = value
        self.admin_tab.app = value
