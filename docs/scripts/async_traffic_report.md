# Traffic report

Script: `py_scripts/async_traffic_report.py`

Signs in with `config_readonly/config_readonly.cfg`. It does not change the PCE.

## What it does

Posts an async Explorer traffic query (`traffic_flows/async_queries`), waits for the job, and writes the flows as JSON and CSV.

The default window is the last 15 minutes UTC. The default policy filter is `allowed`, `potentially_blocked`, `blocked`, and `unknown`.

When `--max-results` is greater than 0 (default 200000), the range is walked in windows. The first window is 1 minute. Its flow count sizes the next window so the next query fills close to the cap. A window that hits the cap is halved and retried, never below 1 minute. The next window starts immediately after the previous one ends. A flow is kept only in the window where it was first seen. `--max-results 0` sends no cap and does not split.

After the query, every source and destination IP is matched against PCE IP lists, including ranges and exclusions, and written to `Source IPlists` and `Destination IPlists`.

Label filters can apply to both sides or to one side. `--label-name`, `--src-label-name`, `--dst-label-name`, `--src-exclude-name`, and `--dst-exclude-name` take a label value or a label group name. The key (app, env, loc, role, or a custom key) is found from that name. Matching is case sensitive. Several names on the same key are OR. Different keys are AND. A label group include matches any label in the group. A label group exclude drops traffic that has any of those labels. The same name on more than one key, or on a label and an IP list, must be written as `key=value` or `iplist:NAME`. `--query-op` is `or` when the source and destination filters are the same, and `and` when they differ. The key-specific flags still work from the command line.

The script runner loads labels, label groups, IP lists, and services when the Traffic report tab opens and lists matches while a name is typed. **Service** and **Exclude service** match a service name, a port such as `443/TCP`, or a process name. A service name includes every port and process on that service. A process name matches `process:NAME`. Matching is case sensitive. **Apply to** chooses both sides, source only, destination only, or source or destination. Both sides shows source include, source exclude, destination include, and destination exclude. Source only or destination only shows that side. Source or destination shows one include and one exclude and uses them on both sides. Several names of the same key are OR. Different keys are AND. Several IP lists are OR with each other and AND with label keys. A workload hostname is matched the same way and the suggestion shows managed or unmanaged. Several hostnames are OR. An IPv4 address with no mask is /32. A mask such as /24 is kept, and the address is an alternative to the labels, IP lists, and workloads. A label group include matches any label in the group. Excluding a name, IP list, workload, or address drops traffic that matches it.

`--payload-file` posts that JSON as-is. The script runner **Query 1** box does the same thing: paste the Explorer query from the PCE UI, and that JSON is sent unchanged. The other form fields are left out of the run. Timeouts still apply. Long Query mode, when it is turned on, still splits that query across its own start and end. The PCE UI `query` block is removed before the POST because the async traffic API rejects that property. Port, protocol, and process stay in `services`.

## Long queries

For a long time range, turn on **Long query** (`--long-query`). The walk starts at `--long-query-window` days, 7 when that value is left empty. A window that hits the result cap is halved until it fits, then the next window starts. A payload in **Query 1** is split the same way across its own start and end.

`--parallel-queries` runs that many windows at the same time. The default is `1`, which runs one window after another. Raising it makes a long query finish sooner. Values from `2` to `8` have been tested successfully.

On the Traffic report tab these are the **Long query** option and the **parallel-queries** field. On the command line:

```bash
python3 py_scripts/async_traffic_report.py --payload-file query.json --long-query --parallel-queries 4
```

## Flags

| Flag | What it does |
| --- | --- |
| `--start-date` | Query start, `YYYY-MM-DD` or ISO-8601. Default is now minus the lookback. |
| `--end-date` | Query end. Default is now UTC. A date-only value is the end of that UTC day. |
| `--days`, `--hours`, `--minutes` | Lookback when `--start-date` is omitted. They add together. Default is 15 minutes. |
| `--policy-decisions` | Comma-separated decisions to include. |
| `--include-allowed` | Add `allowed` to the policy-decision filter. |
| `--max-results N` | Maximum flows per PCE query. `0` disables splitting. |
| `--long-query` | Long Query mode. Recommended for a long time range. |
| `--long-query-window DAYS` | Window size in days for Long Query mode. Default `7` when the mode is on and this is empty. |
| `--parallel-queries N` | Windows to run at the same time. Default `1`. `2` through `8` have been tested successfully. |
| `--query-name TEXT` | Name stored on the async job. |
| `--payload-file FILE` | POST this Explorer query JSON as-is. Other filters are ignored. Long Query mode still splits it across its own start and end. |
| `--query-op` | How source and destination filters combine. |
| `--app`, `--env`, `--loc`, `--label` | Label on both sides. `--label` is `KEY=VALUE` and can be repeated. `app=group:NAME` selects a label group. |
| `--label-name NAME` | Label or label group on both sides. The key is found from the name. Repeatable. |
| `--src-app`, `--src-env`, `--src-loc`, `--src-label` | Label on sources only. |
| `--src-label-name NAME` | Label or label group on sources only. The key is found from the name. |
| `--src-exclude-app`, `--src-exclude-env`, `--src-exclude-loc`, `--src-exclude-label` | Exclude a label from sources. |
| `--src-exclude-name NAME` | Label or label group to exclude from sources. |
| `--dst-app`, `--dst-env`, `--dst-loc`, `--dst-label` | Label on destinations only. |
| `--dst-label-name NAME` | Label or label group on destinations only. The key is found from the name. |
| `--dst-exclude-app`, `--dst-exclude-env`, `--dst-exclude-loc`, `--dst-exclude-label` | Exclude a label from destinations. |
| `--dst-exclude-name NAME` | Label or label group to exclude from destinations. |
| `--service SPEC` | Service to include. Repeatable. Protocol name, `port/proto`, a port range, `process:NAME`, or `windows_service:NAME`. |
| `--exclude-service SPEC` | Service to exclude. Same format. |
| `--sync-timeout`, `--async-timeout`, `--download-timeout` | Idle limits in seconds. `0` means no limit. |
| `--cleanup-temp` | Delete this run's intermediate JSON after the report is written. |

## Output

```text
results/async_traffic_report/
  json/traffic_query_<stamp>_<pid>.json     final
  csv/traffic_query_<stamp>_<pid>.csv       final, Explorer layout
  json/ip_lists_<stamp>_<pid>.json          intermediate
  json/labels_<stamp>_<pid>.json            intermediate, only when label filters are used
```

Workloads, labels, label groups, services, and IP lists downloaded for the query are also copied to `results/shared` under those names. Other scripts' bare `--reuse-workloads`, `--reuse-labels`, and `--reuse-vens` can load the newest copy from there. The traffic query JSON itself is not shared.

## Recommended usage: Explorer payload

Build the query in the PCE Explorer UI, copy the request payload, and paste it into **Query 1** on the Traffic report tab. That is the query that runs. Filters, dates, and services on the form are not applied.

### 1. Raise the Explorer result limits

In the PCE UI:

1. Open **Explorer > Traffic**.
2. Open **More > Result Settings**.
3. Set the maximum values:
   - **Displayed in Traffic:** `25000`
   - **Returned from Database:** `200000`
4. Click **Save**.

Do this before the query you intend to copy. The payload records those limits.

### 2. Copy the payload from the browser

Chrome:

1. Open the menu (the three lines) and choose **More tools > Developer tools**.
2. Open the **Network** tab.
3. Run the traffic query in Explorer.
4. In the captured requests, select the **Flows** entry that has a request payload.
5. Open the **Payload** tab, choose **View source**, and copy the JSON.

Save that JSON in a text file. The same file can be pasted again later, or passed on the command line with `--payload-file`.

### 3. Run it from the script runner

Open the runner if it is not already open:

```bash
./execute/script_runner_ui/script_runner_ui.sh
```

```bat
execute\script_runner_ui\script_runner_ui.bat
```

1. Switch to the **Traffic report** tab.
2. Paste the payload into the **Query 1** box.
3. For a long time range, turn on **Long query**. Set **parallel-queries** above `1` to run several windows at once (`2` to `8` have been tested successfully).
4. Click **Run**.

The output is under `results/async_traffic_report/`. The same saved file can be run without the form:

```bash
python3 py_scripts/async_traffic_report.py --payload-file query.json
```

## How to run

```bash
./execute/async_traffic_report/async_traffic_report.sh
python3 py_scripts/async_traffic_report.py --days 1 --label-name MyApp --label-name PROD
python3 py_scripts/async_traffic_report.py --src-label-name Web --dst-label-name DB --service 443/TCP
```
