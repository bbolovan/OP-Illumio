"""Shared hostname / href list matching for workload scripts.

A row matches when any of these hits:

* short hostname (strip, lowercase, text before the first '.')
* short name, using that same rule
* href (case-insensitive, trailing slash removed)

The first CSV column is the hostname. The second column is an optional
href. A hostname-only file is valid. Comma, semicolon, and tab files are
accepted.
"""

import csv
import os


def short_name_key(value):
    """Case-insensitive short name: strip, lowercase, first label before '.'.

    An empty value, a bare '.', and a value whose first label is empty
    (for example '.example.com') return '' so they never match.
    """
    text = (value or "").strip().lower()
    if not text:
        return ""
    label = text.split(".", 1)[0]
    if not label:
        return ""
    return label


def looks_like_workload_href(value):
    raw = (value or "").strip().lower()
    if not raw:
        return False
    return (
        raw.startswith("/orgs/")
        or raw.startswith("http://")
        or raw.startswith("https://")
        or "/workloads/" in raw
    )


def detect_csv_delimiter(sample):
    """Pick comma, semicolon, or tab from the first non-empty line."""
    line = ""
    for raw in sample.splitlines():
        if raw.strip():
            line = raw
            break
    if not line:
        return ","
    counts = {",": line.count(","), ";": line.count(";"), "\t": line.count("\t")}
    delimiter = max(counts, key=counts.get)
    return delimiter if counts[delimiter] else ","


def load_include_list(path):
    """Load hostnames and optional hrefs from an include or exclude CSV.

    Hostname cells are stored as short-name keys. Href cells are stored
    lowercased with a trailing slash removed. A header row is skipped when
    the first cell is ``hostname`` and the second is blank or ``href``.
    """
    hostnames = set()
    hrefs = set()
    entries = 0
    delimiter = ","
    with open(path, newline="", encoding="utf-8-sig") as handle:
        sample = handle.read(8192)
        handle.seek(0)
        delimiter = detect_csv_delimiter(sample)
        reader = csv.reader(handle, delimiter=delimiter)
        for index, row in enumerate(reader):
            if not row:
                continue
            col0 = (row[0] or "").strip()
            col1 = (row[1] or "").strip() if len(row) > 1 else ""
            host_l = col0.lower()
            href_l = col1.lower()
            if index == 0 and host_l == "hostname" and href_l in ("", "href"):
                continue
            hostname = host_l
            href = href_l
            if hostname and looks_like_workload_href(hostname) and not href:
                href = hostname
                hostname = ""
            key = short_name_key(hostname) if hostname else ""
            if not key and not href:
                continue
            if key:
                hostnames.add(key)
            if href:
                hrefs.add(href.rstrip("/"))
            entries += 1
    if not entries:
        size = os.path.getsize(path)
        if size:
            print(
                "WARNING: no hostname/href entries parsed from {} "
                "(file size {} bytes). Expected hostname in column 1 and "
                "optional href in column 2 (comma, semicolon, or tab).".format(
                    path, size
                )
            )
    else:
        print(
            "  Loaded include list from {} (delimiter {!r}): "
            "{} row(s), {} hostname(s), {} href(s)".format(
                path, delimiter, entries, len(hostnames), len(hrefs)
            )
        )
    return {
        "path": path,
        "delimiter": delimiter,
        "entries": entries,
        "hostnames": hostnames,
        "hrefs": hrefs,
    }


def _href_key(value):
    return (value or "").strip().lower().rstrip("/")


def hostname_side_matches(workload, listed_hostname):
    """True when the listed name is the full hostname, the full name, or either short name.

    The short name is the text before the first '.', compared case-insensitively.
    """
    listed = (listed_hostname or "").strip().lower()
    if not listed:
        return False
    hostname = (workload.get("hostname") or "").strip().lower()
    name = (workload.get("name") or "").strip().lower()
    if listed == hostname or listed == name:
        return True
    listed_short = short_name_key(listed)
    if not listed_short:
        return False
    return listed_short in (
        short_name_key(hostname),
        short_name_key(name),
    )


def load_hostname_href_rows(path):
    """Load ``hostname,href`` pairs. Both columns are required on each row.

    The Idle VEN report matches a workload when one row's href matches and
    that same row's hostname matches as a full hostname, a full name, or a
    short hostname or short name.
    """
    rows = []
    delimiter = ","
    seen = set()
    with open(path, newline="", encoding="utf-8-sig") as handle:
        sample = handle.read(8192)
        handle.seek(0)
        delimiter = detect_csv_delimiter(sample)
        reader = csv.reader(handle, delimiter=delimiter)
        for index, row in enumerate(reader):
            if not row:
                continue
            hostname = (row[0] or "").strip()
            href = (row[1] or "").strip() if len(row) > 1 else ""
            if (
                index == 0
                and hostname.lower() == "hostname"
                and href.lower() in ("", "href")
            ):
                continue
            if looks_like_workload_href(hostname) and not href:
                href = hostname
                hostname = ""
            if not hostname or not href:
                continue
            key = (hostname.lower(), _href_key(href))
            if key in seen:
                continue
            seen.add(key)
            rows.append({"hostname": hostname, "href": href})
    if not rows:
        size = os.path.getsize(path)
        if size:
            print(
                "WARNING: no hostname and href pairs parsed from {} "
                "(file size {} bytes). Each row needs a hostname in column 1 "
                "and an href in column 2 (comma, semicolon, or tab).".format(
                    path, size
                )
            )
    else:
        print(
            "  Loaded {} hostname and href pair(s) from {} (delimiter {!r})".format(
                len(rows), path, delimiter
            )
        )
    return {
        "path": path,
        "delimiter": delimiter,
        "entries": len(rows),
        "rows": rows,
    }


def workload_matches_hostname_and_href(workload, loaded):
    """True when one row matches href and the hostname side together.

    Href is compared case-insensitively with a trailing slash removed.
    The hostname side accepts the full hostname, the full name, or the
    short hostname or short name. The href keeps the match on one workload.
    """
    workload_href = _href_key(workload.get("href"))
    if not workload_href:
        return False
    for row in (loaded or {}).get("rows") or []:
        if _href_key(row.get("href")) != workload_href:
            continue
        if hostname_side_matches(workload, row.get("hostname")):
            return True
    return False


def workload_on_include_list(workload, include):
    """True when short hostname, short name, or href matches the list.

    Hostname, name, and each list hostname use :func:`short_name_key`.
    Href matching is case-insensitive with a trailing slash removed.
    A row matches when any one of those hits; the hostname and href on a
    row are alternatives.
    """
    include_keys = set()
    for raw in include.get("hostnames") or ():
        key = short_name_key(raw)
        if key:
            include_keys.add(key)
    for field in ("hostname", "name"):
        key = short_name_key(workload.get(field))
        if key and key in include_keys:
            return True
    href = (workload.get("href") or "").strip().lower().rstrip("/")
    hrefs = include.get("hrefs") or ()
    if href and href in hrefs:
        return True
    return False
