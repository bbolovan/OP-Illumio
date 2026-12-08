# Idle VEN Compatibility Report

Script: [`py_scripts/Idle_VEN_Compatibility_Report.py`](../../py_scripts/Idle_VEN_Compatibility_Report.py)  
Launchers: `Idle_VEN_Compatibility_Report.sh` (Linux/macOS), `Idle_VEN_Compatibility_Report.bat` (Windows `.exe`)

## Purpose

Builds a workloader-style **compatibility CSV** for idle managed workloads:

1. Load managed workloads (async API), or reuse a previous JSON dump.
2. Keep `enforcement_mode == idle`.
3. Apply optional filters (date window, include/exclude lists, previous report).
4. For each remaining VEN, `GET /orgs/<org>/vens/<ven-id>/compatibility_report` (sync, `--workers` / `--agents` in parallel, default 4).
5. Optionally, when ``--non-green-generate-ven-support-bundle`` is set, POST a support report for yellow/red VENs.
6. Write dated CSVs + JSON under `results/Idle_VEN_Compatibility_Report/`.

Requires `config_readonly/config_readonly.cfg` (PCE login). Connection resets are retried 8 times with doubling waits; HTTP 429 is retried with backoff.

## How to run

From the **project root**:

### Linux / macOS

```bash
./execute/Idle_VEN_Compatibility_Report/Idle_VEN_Compatibility_Report.sh
# or
python3 py_scripts/Idle_VEN_Compatibility_Report.py
```

The `.sh` launcher forwards all flags (`"$@"`).

### Windows (from source)

```bat
py -3.14 py_scripts\Idle_VEN_Compatibility_Report.py
```

### Windows (packaged `.exe`)

```bat
execute\Idle_VEN_Compatibility_Report\Idle_VEN_Compatibility_Report.bat
```

The `.bat` / `.exe` accept the same flags as the Python script.

```bat
Idle_VEN_Compatibility_Report.exe --created-after 15-08-2026 --created-before 17-08-2026
```

## Flags

All filters are optional and combinable. They run **before** any per-VEN compatibility GET.

| Flag | What it does |
| --- | --- |
| `--limit N` | After all other filters, process at most **N** idle VENs (test runs). |
| `--created-after DD-MM-YYYY` | Keep workloads whose `created_at` is **on or after** that UTC date (00:00:00). |
| `--created-before DD-MM-YYYY` | Keep workloads whose `created_at` is **on or before** that UTC date (through 23:59:59.999). |
| `--include-list FILE` | Whitelist. Idle VENs whose `hostname`+`href` appear in the CSV. Hosts in the list that are present but not idle are skipped and written to `csv/idle_ven_not_idle_*.csv`. |
| `--exclude-list FILE` | Skip idle VENs whose `hostname`+`href` appear in the CSV. |
| `--previous-report FILE` | Skip idle VENs already present in a previous compatibility CSV (same `hostname`+`href` match). |
| `--reuse-workloads [FILE]` | Skip the async managed-workloads GET. Load a saved JSON instead. Compatibility GETs still run. |
| `--workers N` (alias `--agents`) | Parallel workers for the per-VEN compatibility_report GETs (default **4**). Each worker still paces 0.2s and retries HTTP 429. Use `--workers 1` for sequential GETs. |
| `--max-memory SIZE` | Soft cap on process memory. Default **2G**. A bare number is megabytes (`512`, `512M`, `4G`). `0` disables the cap. At the cap, buffered CSV rows and raw reports are written to disk and dropped from memory. The run does not stop; every selected VEN is still processed. |
| `--sync-timeout SECONDS` | Max idle time per sync GET (default **60**). Timeouts are retried. `0` disables. |
| `--async-timeout SECONDS` | Max idle time for the async workloads initiation (default **1200**). Timeouts are retried. `0` disables. |
| `--non-green-generate-ven-support-bundle` | POST a VEN support report for **yellow** and **red** status. Default **off**. |

`--help` prints the same list:

```bash
python3 py_scripts/Idle_VEN_Compatibility_Report.py --help
```

### Filter order

1. Idle enforcement  
2. Date window (`--created-after` / `--created-before`)  
3. Include list  
4. Exclude list  
5. Previous report  
6. `--limit`

### Date window (UTC, full days)

Each date is a full UTC calendar day, **00:00:00 through 23:59:59.999**.

Together they are an inclusive period:

```text
--created-after 15-08-2026 --created-before 17-08-2026
```

keeps `created_at` from `2026-08-15 00:00:00 UTC` up to, but not including, `2026-08-18 00:00:00 UTC`.

Format is **DD-MM-YYYY** only (not `YYYY-MM-DD`). If after is later than before, the script exits with an error.

### Include / exclude / previous-report CSV format

First two columns must be **hostname** and **href** (workload href, e.g. `/orgs/<org>/workloads/<uuid>`). Extra columns are ignored.

Comma, semicolon, or tab separated (Excel EU exports often use `;`). Header row `hostname,href` is skipped. Matching is case-insensitive.

Example:

```csv
hostname,href
HOST1,/orgs/1/workloads/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
HOST2,/orgs/1/workloads/11111111-2222-3333-4444-555555555555
```

A previous compatibility report CSV can be passed as-is (`--exclude-list` or `--previous-report`); only the first two columns are used.

### `--reuse-workloads`

Without a path, loads the newest workloads JSON from either place:

- `results/Idle_VEN_Compatibility_Report/json/idle_managed_workloads_*.json`
- `results/shared/workloads_*.json`

That shared file may have been written by this script or by Workload Export. The log prints the path. After the load, the report still keeps only workloads whose enforcement mode is idle.

With a path, loads that JSON. If the file is missing, the script exits and tells you to run once without this flag.

Login is still required: each VEN compatibility report is a live sync GET.

## Examples

Replace paths with yours. The same flags work on the `.sh` and `.bat` launchers.

### Full production run (every idle VEN)

```bash
python3 py_scripts/Idle_VEN_Compatibility_Report.py
```

```bash
./execute/Idle_VEN_Compatibility_Report/Idle_VEN_Compatibility_Report.sh
```

### Test run (first 300 after filters)

```bash
python3 py_scripts/Idle_VEN_Compatibility_Report.py --limit 300
```

### Created on or after a date

```bash
python3 py_scripts/Idle_VEN_Compatibility_Report.py --created-after 01-07-2026
```

### Created on or before a date

```bash
python3 py_scripts/Idle_VEN_Compatibility_Report.py --created-before 31-07-2026
```

### Inclusive period (15–17 August 2026 UTC)

```bash
python3 py_scripts/Idle_VEN_Compatibility_Report.py \
  --created-after 15-08-2026 \
  --created-before 17-08-2026
```

### Only hosts on an include list

```bash
python3 py_scripts/Idle_VEN_Compatibility_Report.py \
  --include-list results/Idle_VEN_Compatibility_Report/csv/include-entries.csv
```

### Skip hosts on an exclude list

```bash
python3 py_scripts/Idle_VEN_Compatibility_Report.py \
  --exclude-list results/Idle_VEN_Compatibility_Report/csv/exclude-entries.csv
```

### Skip VENs already in a previous compatibility report

Copy or keep the previous CSV under another name first if you still need that file. Each run writes a **new dated** file (`idle_ven_compatibility_report_YYYYMMDD_HHMMSS.csv`), so `--previous-report` should point at a specific prior run.

```bash
python3 py_scripts/Idle_VEN_Compatibility_Report.py \
  --previous-report /path/to/previous_idle_ven_compatibility_report.csv
```

### Period + exclude list (typical incremental window)

```bash
python3 py_scripts/Idle_VEN_Compatibility_Report.py \
  --created-after 15-08-2026 \
  --created-before 17-08-2026 \
  --exclude-list results/Idle_VEN_Compatibility_Report/csv/exclude-entries.csv
```

### Period + exclude + previous report

```bash
python3 py_scripts/Idle_VEN_Compatibility_Report.py \
  --created-after 15-08-2026 \
  --created-before 17-08-2026 \
  --exclude-list results/Idle_VEN_Compatibility_Report/csv/exclude-entries.csv \
  --previous-report results/Idle_VEN_Compatibility_Report/csv/idle_ven_compatibility_report_YYYYMMDD_HHMMSS.csv
```

If `--previous-report` points at a dated file from an earlier run, that file is **read fully first** and is not overwritten (this run writes a new dated CSV).

### Parallel compatibility GETs (default is 4 workers)

```bash
python3 py_scripts/Idle_VEN_Compatibility_Report.py --workers 8
python3 py_scripts/Idle_VEN_Compatibility_Report.py --agents 1   # sequential
```

### Reuse last workloads download (skip async GET)

```bash
python3 py_scripts/Idle_VEN_Compatibility_Report.py --reuse-workloads
```

Same filters, no second async workloads pull:

```bash
python3 py_scripts/Idle_VEN_Compatibility_Report.py \
  --reuse-workloads \
  --created-after 15-08-2026 \
  --created-before 17-08-2026 \
  --exclude-list results/Idle_VEN_Compatibility_Report/csv/exclude-entries.csv
```

### Reuse a specific workloads JSON

```bash
python3 py_scripts/Idle_VEN_Compatibility_Report.py \
  --reuse-workloads results/shared/workloads.json \
  --include-list include.csv
```

### Windows cmd examples

```bat
py -3.14 py_scripts\Idle_VEN_Compatibility_Report.py --created-after 15-08-2026 --created-before 17-08-2026 --exclude-list results\Idle_VEN_Compatibility_Report\csv\exclude-entries.csv

py -3.14 py_scripts\Idle_VEN_Compatibility_Report.py --reuse-workloads --include-list results\Idle_VEN_Compatibility_Report\csv\include-entries.csv
```

## Output

```text
results/Idle_VEN_Compatibility_Report/
├── csv/idle_ven_compatibility_report_YYYYMMDD_HHMMSS.csv
├── csv/ven_support_report_requests_YYYYMMDD_HHMMSS.csv
├── json/idle_managed_workloads.json
└── json/compatibility_reports.json
```

| File | Contents |
| --- | --- |
| `csv/idle_ven_compatibility_report_YYYYMMDD_HHMMSS.csv` | One row per processed idle VEN (`hostname`, `href`, status, labels, checks, `raw_data`, trailing `detail`). Yellow/red stay in `status`; empty reports, missing `ven.href`, and GET failures are included with `warning` / `error` plus `detail`. |
| `csv/ven_support_report_requests_YYYYMMDD_HHMMSS.csv` | Written only with `--non-green-generate-ven-support-bundle`. Yellow/red VENs (`hostname`, `ven_href`, `http_code`) |
| `json/idle_managed_workloads.json` | Parsed managed-workloads dump (written only when async GET runs, not on `--reuse-workloads`). A copy is also written to `results/shared/workloads_*.json`. Workload Export can load it with `--reuse-workloads`. |
| `json/compatibility_reports.json` | Raw per-VEN API bodies (checkpointed every 100 rows) |

CSV is rewritten every 100 exported rows (including warning/error rows) and at the end.

## Filter summary

At the end of a run:

```text
Filter summary
  Idle VENs: 139708
  Workloads source: reused .../json/idle_managed_workloads.json
  --created-after / --created-before 15-08-2026 .. 17-08-2026 (UTC, inclusive): 2765 matched
      skipped: 136943 outside window
  --include-list: not used
  --exclude-list: 1660 matched (skipped)  [1660 entries in exclude-entries.csv]
  --previous-report: 39 matched (skipped)  [1699 entries in previous.csv]
  Processed after filters: 1066
  Compatibility rows exported: 1066
  Green: 900
  Warning: 80 workloads
    host-a.example.com  /orgs/1/workloads/111
    host-b.example.com  /orgs/1/workloads/222
  Error:   86 workloads
    host-c.example.com  /orgs/1/workloads/333
    host-d.example.com  /orgs/1/workloads/444
    qualify_status yellow (warning): 70
    qualify_status red (error): 76
    empty/missing report or no ven.href (warning): 10
    fetch/report errors: 10
    (Warning = yellow + empty/missing report; Error = red + GET/parse failures; each workload counted once, Error wins)
```

Unused flags are marked `not used`. “Matched” for include = kept; for exclude / previous-report = skipped.

Warning and Error hosts are listed under those counts (`hostname` and `href`, one per line, in CSV process order). Empty buckets print the count only.

**Warning** vs **Error** (each processed workload counted once; Error wins if both apply):

- **Warning:** `qualify_status` yellow, empty/missing compatibility report, or no `ven.href`.
- **Error:** `qualify_status` red, or GET/parse/HTTP failure (including exhausted 429).

Those rows stay in the CSV. `status` is the colour (`green` / `yellow` / `red` / `na`) when the report was usable; fetch failures use `error`; empty/missing reports use `warning`. The message is in the trailing `detail` column (blank for green/ok).
