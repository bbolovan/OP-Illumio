# Workload CSV export

Script: `py_scripts/Workload_Export.py`

Signs in with `config_readonly/config_readonly.cfg`. It does not change the PCE.

## What it does

Downloads workloads and labels with the async PCE APIs, attaches label hrefs to each workload, and writes one CSV with the same columns as workloader `wkld-export`. Deleted workloads are skipped. Label columns are every label key in use, sorted the same way as workloader, and inserted after `href`.

Job-status polls and the result download retry on HTTP 429. The wait uses the PCE `Retry-After` header when it is present.

`--include-list` keeps a workload when its short hostname, its short name, or its href matches a row. The short name is the text before the first `.`, compared case-insensitively. The Idle VEN include file uses this same check.

Two helper modes do not filter the main export. They match non-deleted managed workloads by that same short hostname or short name:

- `--prepare-idle-compat-input` reads a hostname-only CSV and writes `hostname,href` for the Idle VEN report.
- `--prepare-enforcement-input` plus `--desired-enforcement-mode` writes `hostname,href,enforcement_mode` for the enforcement-change script.
- `--prepare-suspend-input` writes `hostname,href,suspend_action` with `suspend_action` `suspend` for `managed_workload_operations.py --operation pce_suspend --input`.
- `--prepare-clear-suspension-input` writes the same columns with `suspend_action` `active` for `--operation pce_clear_suspension --input`.
- `--check-workload-present` reads a hostname list and writes one row per name. The short name (text before the first `.`) is matched against the workload hostname or name, for both managed and unmanaged workloads.

Unmatched names from the Idle VEN, enforcement, suspend, and clear-suspension helpers go to a sidecar `*_unmatched.csv`. The presence check keeps every input hostname in one CSV, including names that are not on the PCE.

While the export CSV is written, the log prints how many workloads have been exported out of the total.

A download of workloads or labels is also copied to `results/shared`. Bare `--reuse-workloads` and `--reuse-labels` then pick the newest copy from this script's `json/` folder or from that shared folder, including a file written by the Idle VEN report, Endpoint corporate subnets, Express Check sync, or `Collect_Shared_Collections.py`. The log prints the path. An explicit file path is loaded as given. See the user guide section **Shared JSON reuse**.

## Flags

| Flag | What it does |
| --- | --- |
| `--limit N` | Export at most N non-deleted workloads. |
| `--managed-only` | Managed workloads only. |
| `--name TEXT` | Partial, case-insensitive match on the workload name. |
| `--online true\|false` | Online or offline. Omit to include both. |
| `--ven-type VALUE` | `server`, `endpoint`, or `containerized`. Repeat for OR. |
| `--label VALUE` | Label value to match. Repeat for OR. Use `KEY=NAME` when the same name exists on more than one key. |
| `--enforcement-mode MODE` | `idle`, `visibility_only`, `selective`, or `full`. Repeat for OR. |
| `--include-list FILE` | Keep workloads listed in this CSV. |
| `--created-after DATE` | `created_at` on or after this UTC date. Applied locally. |
| `--last-heartbeat-after DATE` | Heartbeat on or after this time. |
| `--last-heartbeat-before DATE` | Heartbeat on or before this time. |
| `--reuse-workloads [FILE]` | Skip the workloads download. With no file, the newest workloads JSON in `results/Workload_Export/json/` or `results/shared/` is used. |
| `--reuse-labels [FILE]` | Skip the labels download. With no file, the newest labels JSON in `results/Workload_Export/json/` or `results/shared/` is used. |
| `--prepare-idle-compat-input FILE` | Build an Idle VEN include CSV. |
| `--prepare-enforcement-input FILE` | Build an enforcement-change CSV. Requires `--desired-enforcement-mode`. |
| `--desired-enforcement-mode MODE` | Mode written into that CSV. |
| `--prepare-suspend-input FILE` | Build `hostname,href,suspend_action` with action `suspend`. |
| `--prepare-clear-suspension-input FILE` | Build `hostname,href,suspend_action` with action `active`. |
| `--pce-ui-url URL` | PCE UI URL for the workload details link. Default `https://pce.example.com:443`. |
| `--check-workload-present FILE` | Check a hostname list against the PCE. Match the short name to hostname or name. |
| `--sync-timeout`, `--async-timeout`, `--download-timeout` | Idle limits in seconds. `0` means no limit. |
| `--result-filename-prepend TEXT` | Text added to the start of every result CSV name. Spaces and other characters that are not letters or digits become `-`. `CHG001` writes `CHG001_workloader-wkld-export_<stamp>_<pid>.csv`. Helper CSVs, including unmatched sidecars, use the same prefix. JSON downloads are not renamed. |
| `--cleanup-temp` | Delete this run's intermediate JSON after the CSV is written. |

## Presence check

`--check-workload-present` writes `csv/workload_present_on_pce_<stamp>_<pid>.csv`. One row per input hostname. The short name is the text before the first `.`, compared without case to the workload hostname and the workload name. Deleted workloads are ignored.

| Column | Meaning |
| --- | --- |
| hostname | Hostname from the input file. |
| name | PCE name of the first managed match, or the first unmanaged match. |
| href | Href of that same workload. |
| pce_url | Link built from `--pce-ui-url` plus `/#/workloads/<workload-id>`. Default base is `https://pce.example.com:443`. |
| ven_href | VEN href of that same workload. |
| managed_workload_check | `yes` when at least one managed workload matches. |
| managed_workload_count | How many managed workloads match. |
| managed_workload_found | `FOUND` when the managed count is above 0, otherwise `NOT FOUND`. |
| first_managed_workload_href | Href of the first managed match. |
| unmanaged_workload_check | `yes` when at least one unmanaged workload matches. |
| unmanaged_workload_count | How many unmanaged workloads match. |
| first_unmanaged_workload_href | Href of the first unmanaged match. |
| present_on_pce | Status below. |

| Managed | Unmanaged | present_on_pce |
| --- | --- | --- |
| more than 0 | more than 0 | `FOUND - Managed Workload Match and Unmanaged Workload Match` |
| more than 0 | 0 | `FOUND - Managed Workload Match only` |
| 0 | more than 0 | `NOT FOUND - Managed Workload Not Present and Unmanaged Workload Match` |
| 0 | 0 | `NOT FOUND - Managed Workload Not Present and Unmanaged Not Present` |

## Output

```text
results/Workload_Export/
  csv/workloader-wkld-export_<stamp>_<pid>.csv
  csv/idle_ven_include_<stamp>_<pid>.csv            optional helper
  csv/ven_enforcement_input_<stamp>_<pid>.csv       optional helper
  csv/ven_suspend_input_<stamp>_<pid>.csv           optional helper
  csv/ven_clear_suspension_input_<stamp>_<pid>.csv  optional helper
  csv/workload_present_on_pce_<stamp>_<pid>.csv     optional presence check
  json/workloads_<stamp>_<pid>.json                 intermediate
  json/labels_<stamp>_<pid>.json                    intermediate
```

`--result-filename-prepend CHG001` puts that text in front of every CSV name, for example `csv/CHG001_workloader-wkld-export_<stamp>_<pid>.csv`. The JSON files keep their names.

## How to run

```bash
./execute/Workload_Export/Workload_Export.sh
python3 py_scripts/Workload_Export.py --limit 500
python3 py_scripts/Workload_Export.py --prepare-enforcement-input hostnames.csv --desired-enforcement-mode visibility_only
python3 py_scripts/Workload_Export.py --prepare-suspend-input hostnames.csv
python3 py_scripts/Workload_Export.py --prepare-clear-suspension-input hostnames.csv
```
