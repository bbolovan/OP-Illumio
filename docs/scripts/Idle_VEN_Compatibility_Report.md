# Idle VEN compatibility

Script: `py_scripts/Idle_VEN_Compatibility_Report.py`

Signs in with `config_readonly/config_readonly.cfg`. It does not change workload enforcement. With one optional flag it can request a VEN support report.

## What it does

Builds a workloader-style compatibility CSV for idle managed workloads.

1. Load managed workloads (async), or reuse the newest workloads JSON from this script's `json/` folder or from `results/shared` with `--reuse-workloads`.
2. Keep workloads whose `enforcement_mode` is `idle`.
3. Apply the optional date, include, exclude, and previous-report filters.
4. For each remaining VEN, `GET /orgs/<org>/vens/<ven-id>/compatibility_report`.
5. Map the qualify tests into the fixed workloader columns (mostly `green`, `yellow`, `red`, or `na`).
6. Write every processed idle VEN. Empty reports and missing data are warnings. Fetch or parse failures are errors. The trailing `detail` column holds the message.

`--workers` (alias `--agents`) is the number of parallel compatibility reads. Default 4. Each worker waits 0.2 seconds between requests and retries HTTP 429.

`--non-green-generate-ven-support-bundle` POSTs a VEN support-report request for each idle VEN whose compatibility status is yellow or red. It is off by default.

The CSV is checkpointed every 100 rows.

The managed-workloads download is also copied to `results/shared` as `workloads_<stamp>_<pid>.json`. Bare `--reuse-workloads` compares that folder with this script's own `json/` folder and loads the newest file. Workload Export can supply that shared file. The report still keeps only `enforcement_mode == idle` after the load. An explicit file path is loaded as given.

`--max-memory SIZE` is a soft cap. The default is `2G`. A bare number is megabytes. `0` disables the cap. When the process reaches the cap, buffered rows and raw reports are written to disk and dropped from memory, and the run continues until every selected VEN is finished. It does not stop at the cap.

## Filters

All of these can be combined. They run before any compatibility read.

| Flag | What it does |
| --- | --- |
| `--created-after DD-MM-YYYY` | Workload `created_at` on or after this UTC date. |
| `--created-before DD-MM-YYYY` | Workload `created_at` on or before this UTC date. |
| `--include-list FILE` | Keep a VEN when the row href matches and the hostname matches as the full hostname, the full name, or the short hostname or short name. A matched host that is not idle is skipped and written to `csv/idle_ven_not_idle_*.csv` with its enforcement mode. Compatibility still runs for the idle hosts. |
| `--exclude-list FILE` | Skip VENs that match this CSV with that same hostname-and-href check. |
| `--previous-report FILE` | Skip VENs that match a previous compatibility CSV with that same hostname-and-href check. |
| `--reuse-workloads [FILE]` | Skip the managed-workloads download. With no file, the newest workloads JSON in this script's `json/` folder or `results/shared/` is used. Compatibility reads still run. |
| `--limit N` | Process at most N idle workloads after the filters. |
| `--workers N` | Parallel compatibility reads. |
| `--max-memory SIZE` | Soft memory cap. Default `2G`. A bare number is megabytes. `0` disables the cap. At the cap, buffered results are written to disk and the run continues. |

## Output

```text
results/Idle_VEN_Compatibility_Report/
  csv/idle_ven_compatibility_report_<stamp>_<pid>.csv
  csv/idle_ven_not_idle_<stamp>_<pid>.csv
  csv/ven_support_report_requests_<stamp>_<pid>.csv
  json/idle_managed_workloads_<stamp>_<pid>.json
  json/compatibility_reports_<stamp>_<pid>.json
```

## How to run

```bash
./execute/Idle_VEN_Compatibility_Report/Idle_VEN_Compatibility_Report.sh
python3 py_scripts/Idle_VEN_Compatibility_Report.py --reuse-workloads --created-after 15-08-2026 --created-before 17-08-2026
```
