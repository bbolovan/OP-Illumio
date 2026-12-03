# Operational-Illumio-UI

This project provides Illumio PCE management and operational tools. This checkout starts with the workload CSV export, the async Explorer traffic report, and the desktop runner that launches them.

The layout matches Illumio Tools. Only the pieces these three scripts need are included.

## Layout

```text
py_scripts/
  Workload_Export.py          workloader wkld-export compatible CSV
  async_traffic_report.py     Explorer async traffic query, JSON + CSV
  script_runner_ui.py         desktop UI; one tab per script in this folder
core_py/                      PCE client, config form, filters, progress
execute/<script>/             .sh and .bat launchers
docs/scripts/                 readme opened from the runner
config_readonly/              read-only PCE account (created locally)
config_admin/                 privileged account path (unused by these scripts)
results/<script>/             output, created on each run
```

`script_runner_ui.py` lists every other Python file in `py_scripts/`. With this checkout that is Workload Export and Traffic Report, plus the Config and Settings tabs.

## Setup

```bash
python3 -m pip install -r requirements.txt
```

The scripts sign in with `config_readonly/config_readonly.cfg`. That file is not in git. Create it from the Config tab in the runner, or from the command line:

```bash
python3 core_py/create_config_file.py --read-only
```

Use a read-only PCE account. These scripts do not change the PCE.

## Run

```bash
./execute/script_runner_ui/script_runner_ui.sh
./execute/Workload_Export/Workload_Export.sh
./execute/async_traffic_report/async_traffic_report.sh
```

```bash
python3 py_scripts/script_runner_ui.py
python3 py_scripts/Workload_Export.py
python3 py_scripts/async_traffic_report.py
```

On Windows, use the matching `.bat` file under `execute\`.

Output lands in `results/Workload_Export/` and `results/async_traffic_report/`. The runner writes logs and saved schedules under `results/script_runner_ui/`.
