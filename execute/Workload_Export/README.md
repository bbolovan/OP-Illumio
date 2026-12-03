# Workload export (workloader ``wkld-export`` compatible)

Script: [`py_scripts/Workload_Export.py`](../../py_scripts/Workload_Export.py)  
Launchers: `Workload_Export.sh` (Linux/macOS), `Workload_Export.bat` (Windows)

## Purpose

Downloads **all workloads** and **all labels** with the existing async PCE helpers, merges label hrefs onto each workload, and writes one CSV with the same columns as workloader `wkld-export`.

Job-status polls (`GET /jobs/<uuid>`) and the result download retry automatically on **HTTP 429 Too Many Requests**. The wait prefers the PCE `Retry-After` header, otherwise uses linear backoff (5s, 10s, 15s, …, up to 10 retries). If the PCE is still rate-limiting after that, wait a minute and run again.

Deleted workloads are skipped. Label columns are every label key in use, sorted the same way as workloader (ASCII), inserted after `href`.

## How to run

From the project root:

```bash
./execute/Workload_Export/Workload_Export.sh
python3 py_scripts/Workload_Export.py
```

```bat
execute\Workload_Export\Workload_Export.bat
py -3.14 py_scripts\Workload_Export.py
```

## Flags

| Flag | What it does |
| --- | --- |
| `--limit N` | Export at most N non-deleted workloads (test runs). |
| `--include-list FILE` | Optional whitelist. Keep workloads whose `hostname` (case-insensitive) or `href` appears in the CSV. Same layout as Idle VEN Compatibility Report `--include-list` (`hostname`, optional `href`). Omit to export every workload that passes the other filters. |
| `--prepare-idle-compat-input FILE` | Hostname-only CSV (`hostname` column, one value per line). Resolves each entry to a managed workload by **name or hostname** (case-insensitive) and writes `hostname,href` for Idle VEN Compatibility Report `--include-list`. Unmatched names go to a sidecar `*_unmatched.csv`. |
| `--prepare-enforcement-input FILE` | Same hostname-only CSV. Resolves managed workloads by **name or hostname** and writes `hostname,href,enforcement_mode` for the VEN enforcement-change scripts. Requires `--desired-enforcement-mode`. |
| `--desired-enforcement-mode MODE` | Mode written into the enforcement helper CSV: `idle`, `visibility_only`, `selective`, or `full`. |
| `--pce-ui-url URL` | PCE UI URL for the workload details link. Default `https://pce.example.com:443`. |
| `--check-workload-present FILE` | Hostname list. Matches the short name (before the first `.`) to the workload hostname or name, and writes managed and unmanaged counts plus a PCE UI link. |
| `--reuse-workloads [FILE]` | Skip the async workloads GET. With no file, load the newest workloads JSON in `results/Workload_Export/json/` or `results/shared/`. |
| `--reuse-labels [FILE]` | Skip the async labels GET. With no file, load the newest labels JSON in `results/Workload_Export/json/` or `results/shared/`. |

## Prepare helper CSVs

These flags do **not** filter the main wkld-export. They match against every **non-deleted managed** workload in the download.

Input (both helpers):

```csv
hostname
web-01
web-01.example.com
APP-HOST
```

Idle VEN Compatibility Report include file (first two columns, this order):

```csv
hostname,href
web-01,/orgs/1/workloads/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
```

Enforcement-change input (column names; hostname, href, enforcement_mode):

```csv
hostname,href,enforcement_mode
web-01,/orgs/1/workloads/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee,visibility_only
```

The `hostname` written in the helper CSV is the PCE hostname (what the downstream scripts compare), even when the input row matched the workload `name`.

```bash
python3 py_scripts/Workload_Export.py \
  --prepare-idle-compat-input hostnames.csv \
  --reuse-workloads --reuse-labels

python3 py_scripts/Workload_Export.py \
  --prepare-enforcement-input hostnames.csv \
  --desired-enforcement-mode visibility_only \
  --reuse-workloads --reuse-labels
```

## Examples

```bash
# full export
python3 py_scripts/Workload_Export.py

# sample
python3 py_scripts/Workload_Export.py --limit 500

# rebuild CSV from the newest local or shared download (no async GET)
python3 py_scripts/Workload_Export.py --reuse-workloads --reuse-labels

# only hosts on an include list (Idle VEN include CSV works too)
python3 py_scripts/Workload_Export.py --include-list include.csv

# resolve hostnames -> Idle VEN include CSV (hostname,href)
python3 py_scripts/Workload_Export.py --prepare-idle-compat-input hostnames.csv

# resolve hostnames -> enforcement-change CSV
python3 py_scripts/Workload_Export.py \
  --prepare-enforcement-input hostnames.csv \
  --desired-enforcement-mode visibility_only
```

## Output

```text
results/Workload_Export/
├── csv/workloader-wkld-export-YYYYMMDD_HHMMSS.csv
├── csv/idle_ven_include_YYYYMMDD_HHMMSS.csv              (with --prepare-idle-compat-input)
├── csv/idle_ven_include_unmatched_YYYYMMDD_HHMMSS.csv    (unmatched names, if any)
├── csv/ven_enforcement_input_YYYYMMDD_HHMMSS.csv         (with --prepare-enforcement-input)
├── csv/ven_enforcement_input_unmatched_YYYYMMDD_HHMMSS.csv
├── json/workloads.json
└── json/labels.json
```

`--result-filename-prepend CHG001` puts that text at the start of every CSV name (`CHG001_workloader-wkld-export-...csv` and the helper CSVs). Spaces and other characters that are not letters or digits become `-`. JSON files are not renamed.
