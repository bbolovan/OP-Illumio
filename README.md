# OP Illumio

Desktop tools for an Illumio PCE. This checkout includes the workload CSV export, the Explorer traffic report, the idle VEN compatibility report, and the runner that launches them.

The window title is **OP Illumio**. It opens on **OP Illumio - Dashboard**. The Page menu lists that dashboard, Config, the scripts turned on in UI settings, and UI settings. The dashboard lists those pages in the saved order, and each name opens that page. Config has a Read-only tab and an Admin tab.

## Layout

```text
OP-ILLUMIO-START.sh           start the desktop runner (macOS / Linux)
OP-ILLUMIO-START.bat          start the desktop runner (Windows)
VERSION                       release version
py_scripts/
  Workload_Export.py                  download workloads to a CSV
  async_traffic_report.py             download Explorer traffic flows to a CSV
  Idle_VEN_Compatibility_Report.py    check idle VENs and save a compatibility CSV
  script_runner_ui.py                 desktop runner
core_py/                      PCE client, Config page, filters, progress
execute/<script>/             per-script .sh and .bat launchers
docs/scripts/                 readme opened from the runner
config_readonly/              read-only PCE account (created locally)
config_admin/                 admin PCE account (created only when filled in)
results/<script>/             output, created on each run
results/shared/               newest workloads and labels, reused across runs
```

`script_runner_ui.py` lists every other Python file in `py_scripts/`. With this checkout that is Workload Export, Traffic Report, and Idle VEN Compatibility. Config and UI settings are runner pages. The dashboard stays first. UI settings stays last.

## Setup

```bash
python3 -m pip install -r requirements.txt
```

The scripts sign in with `config_readonly/config_readonly.cfg`. That file is not in git. Create it from the Config tab, or from the command line:

```bash
python3 core_py/create_config_file.py --read-only
```

Use a read-only service account. These scripts do not change the PCE.

On Config, leave the admin username and password empty and no admin file is written. Fill both to create `config_admin/config_admin.cfg` for later scripts that modify the PCE.

## Start

From the project folder, or from anywhere using the full path:

```bash
./OP-ILLUMIO-START.sh
```

Windows:

```bat
OP-ILLUMIO-START.bat
```

Set `PYTHON` to a full interpreter path when `python3` (or `python` on Windows) is not the one you want.

Each script can still be started on its own:

```bash
./execute/Workload_Export/Workload_Export.sh
./execute/async_traffic_report/async_traffic_report.sh
./execute/Idle_VEN_Compatibility_Report/Idle_VEN_Compatibility_Report.sh
```

```bash
python3 py_scripts/Workload_Export.py
python3 py_scripts/async_traffic_report.py
python3 py_scripts/Idle_VEN_Compatibility_Report.py
```

On Windows, use the matching `.bat` file under `execute\`.

Output lands in `results/Workload_Export/`, `results/async_traffic_report/`, and `results/Idle_VEN_Compatibility_Report/`. The runner writes logs and saved schedules under `results/script_runner_ui/`.
