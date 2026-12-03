"""Short on-form hint and an Info popup for a parameter's full help."""

import re

from tkinter import messagebox, ttk

# Longer phrases are checked first. Each value is a one-line description of
# what that parameter does; the Info button still shows the original help.
_SUMMARIES = (
    ("start the web service, or stop", "Start or stop Illumio Express"),
    ("address to listen on", "Address the service listens on"),
    ("port to listen on", "Port the service listens on"),
    ("listen on all interfaces", "Let other machines connect"),
    ("use plaintext http", "Use HTTP instead of HTTPS"),
    ("path to the tls certificate", "TLS certificate file"),
    ("path to the tls private key", "TLS private key file"),
    ("pce ui url used for the workload", "Base address for workload links"),
    ("hostnames to check on the pce", "Check whether these hostnames exist on the PCE"),
    ("csv of hostnames and an optional href", "CSV of hostnames and hrefs"),
    ("paste hostnames in the script window", "Paste hostnames, one per line"),
    ("how many agents read a workload", "How many agents run at once"),
    ("read at most this many input rows", "Read only the first N rows"),
    ("writes hostname,href,enforcement_mode", "Write hostname, href, and enforcement mode"),
    ("writes hostname,href for idle", "Write hostname and href for idle workloads"),
    ("enforcement mode written into", "Mode written into that CSV"),
    ("rollback csv of its current", "Preview the change and save a rollback file"),
    ("phase 1 only", "Plan the change, do not apply it"),
    ("read-only post-change check", "Check the result, do not change it"),
    ("skip the pre-update hostname-match", "Skip the hostname check before updating"),
    ("skip the post-update per-workload", "Skip the check after the update"),
    ("skip the post-put per-workload", "Skip the check after each update"),
    ("bulk endpoint to use", "Which bulk API to call"),
    ("workloads per bulk operation", "How many workloads per bulk call"),
    ("pause between bulk operations", "Pause between bulk calls"),
    ("parallel workers for the pre-update", "How many checks run at once"),
    ("wait after the last bulk operation", "Wait before checking the update"),
    ("apply the proposed label", "Apply the proposed label changes"),
    ("parallel workers for the phase-1", "How many requests run at once"),
    ("parallel agents for the phase-1", "How many requests run at once"),
    ("read-only check: get each workload", "Check that labels already match the CSV"),
    ("keys that do not appear as a column", "Keep labels that are not in the CSV"),
    ("when true, remove label keys", "Remove labels that are not in the CSV"),
    ("only add or update labels", "Add labels without clearing others"),
    ("admin config to authenticate", "Config file used to log in"),
    ("csv with href", "CSV of workloads to update"),
    ("csv with hostname", "CSV of hostnames and labels"),
    ("process at most n rows", "Process only the first N rows"),
    ("process at most n workloads of each", "Limit workloads of each VEN type"),
    ("process at most n idle", "Limit how many idle VENs are checked"),
    ("export at most n", "Export only N workloads"),
    ("applied to endpoint vens only", "Endpoint hostnames to include"),
    ("same format as idle ven", "Keep only workloads in this CSV"),
    ("get a compatibility get", "Only check VENs listed in this CSV"),
    ("are skipped (no compatibility", "Skip VENs listed in this CSV"),
    ("previous compatibility csv", "Skip VENs already in this report"),
    ("skip the async managed-workloads", "Reuse a saved workloads file"),
    ("skip the async workloads get", "Reuse a saved workloads file"),
    ("skip the async labels get", "Reuse a saved labels file"),
    ("exception networks csv", "Drop these networks from the report"),
    ("optional infoblox", "Treat Infoblox networks as corporate"),
    ("networks with prefix length", "Prefix size that counts as a large network"),
    ("drop unique endpoint subnets", "Drop subnets older than this age"),
    ("also write two plain-text ip lists", "Also write plain-text IP lists"),
    ("prefix is greater than", "Replace prefixes larger than X"),
    ("prefix is less than or equal", "Replace prefixes of this size or smaller"),
    ("initial prefix x to calculated", "Map one prefix to another"),
    ("same as --subnet-modifier-1", "Map one prefix to another"),
    ("save include-list", "Save these settings under a name"),
    ("load a previously saved filter", "Load settings saved under a name"),
    ("fetch events for this single", "Events for one UTC day"),
    ("created_at is on or after", "Created on or after this date"),
    ("created_at is on or before", "Created on or before this date"),
    ("parallel workers for the per-ven", "How many compatibility checks run at once"),
    ("soft cap on this process", "Flush results to disk at this memory size"),
    ("text placed at the start of every result", "Text added to the start of CSV filenames"),
    ("cmdb export csv", "CMDB export CSV"),
    ("saved field and regex mapping", "Saved CMDB field and regex mapping"),
    ("workload json from a previous", "Workload JSON file"),
    ("labels json used to resolve", "Labels JSON file"),
    ("last illumio express check sync", "Use the Illumio Express sync"),
    ("ven support-report request", "Request a support report for yellow or red"),
    ("only managed workloads", "Managed workloads only"),
    ("get name=", "Match this workload name"),
    ("get online=", "Online or offline only"),
    ("whose ven type is this value", "Only this VEN type"),
    ("label value/name to match", "Only workloads with this label"),
    ("only this enforcement mode", "Only this enforcement mode"),
    ("last_heartbeat_on[gte]", "Heartbeat on or after this time"),
    ("last_heartbeat_on[lte]", "Heartbeat on or before this time"),
    ("query start", "When the query starts"),
    ("query end", "When the query ends"),
    ("lookback window in days", "How many days to look back"),
    ("lookback window in hours", "How many hours to look back"),
    ("lookback window in minutes", "How many minutes to look back"),
    ("comma-separated policy decisions", "Which policy decisions to include"),
    ("add 'allowed'", "Include allowed flows"),
    ("maximum flows per pce query", "Maximum flows in one query"),
    ("name stored on the pce", "Name stored on the query job"),
    ("json file as the post body", "Send this JSON instead of a built query"),
    ("sources_destinations_query_op", "How source and destination filters combine"),
    ("max idle time in seconds for each sync", "Idle limit for ordinary requests"),
    ("max idle time in seconds for async job", "Idle limit for starting a job"),
    ("async result-file download", "Idle limit for downloading results"),
    ("delete the intermediate json", "Delete this run's temporary files"),
    ("application label value (key=app) on sources and destinations", "App label on both sides"),
    ("environment label value (key=env) on sources and destinations", "Environment label on both sides"),
    ("location label value (key=loc) on sources and destinations", "Location label on both sides"),
    ("extra label on sources and destinations", "Extra label on both sides"),
    ("application label value (key=app) on sources only", "App label on the source"),
    ("environment label value (key=env) on sources only", "Environment label on the source"),
    ("location label value (key=loc) on sources only", "Location label on the source"),
    ("extra source-only include label", "Extra label on the source"),
    ("exclude this application (key=app) from sources", "Exclude this app from sources"),
    ("exclude this environment (key=env) from sources", "Exclude this environment from sources"),
    ("exclude this location (key=loc) from sources", "Exclude this location from sources"),
    ("extra source exclude label", "Extra label to exclude from sources"),
    ("application label value (key=app) on destinations only", "App label on the destination"),
    ("environment label value (key=env) on destinations only", "Environment label on the destination"),
    ("location label value (key=loc) on destinations only", "Location label on the destination"),
    ("extra destination-only include label", "Extra label on the destination"),
    ("exclude this application (key=app) from destinations", "Exclude this app from destinations"),
    ("exclude this environment (key=env) from destinations", "Exclude this environment from destinations"),
    ("exclude this location (key=loc) from destinations", "Exclude this location from destinations"),
    ("extra destination exclude label", "Extra label to exclude from destinations"),
    ("label or label group name on sources and destinations", "Label or group on both sides. Case sensitive."),
    ("label or label group name on sources only", "Label or group on the source. Case sensitive."),
    ("label or label group name on destinations only", "Label or group on the destination. Case sensitive."),
    ("label or label group name to exclude from sources", "Label or group to exclude from sources. Case sensitive."),
    ("label or label group name to exclude from destinations", "Label or group to exclude from destinations. Case sensitive."),
    ("how many times each api call is tried", "How many times each API call is tried"),
    (
        "how many traffic query windows to run at the same time",
        "How many traffic query windows run at once",
    ),
    ("smallest traffic query window", "Smallest traffic query window"),
    (
        "directory of window json files from one traffic report run",
        "Directory of saved traffic query windows",
    ),
    ("optional destination-to-source traffic report", "Destination-to-source traffic report"),
    ("source-to-destination traffic report", "Source-to-destination traffic report"),
    ("include this service", "Services to include"),
    ("exclude this service", "Services to exclude"),
    ("print what would change", "Show what would change, then stop"),
    ("one value per line", "One value per line"),
    ("enable this option", "Turn this option on"),
)

_TRAILING = {
    "a", "an", "the", "and", "or", "to", "for", "of", "with", "on", "in", "at",
    "by", "from", "after", "before", "whose", "this", "that", "so", "when",
    "if", "as", "into", "per", "than", "is", "are", "its", "their",
}


def _normalize(text):
    return " ".join((text or "").split()).lower()


def _fallback(text):
    """A few words from the help, ending on a complete word."""
    cleaned = re.sub(r"\s*\([^)]*\)", "", text or "")
    cleaned = re.split(r"[.!?]", cleaned, maxsplit=1)[0]
    cleaned = re.split(r"\b(?:example|ignored|default)\b", cleaned, maxsplit=1, flags=re.I)[0]
    words = cleaned.split()[:7]
    while words and words[-1].lower().strip(".,;:") in _TRAILING:
        words.pop()
    if not words:
        words = (text or "").split()[:4]
    phrase = " ".join(words).strip(" .;,:")
    if not phrase:
        return ""
    return phrase[0].upper() + phrase[1:]


def brief_help(text):
    """One-line description of what the parameter does."""
    full = " ".join((text or "").split())
    if not full:
        return ""
    folded = _normalize(full)
    for needle, summary in _SUMMARIES:
        if needle in folded:
            return summary
    return _fallback(full)


def add_field_help(parent, row, help_text, title, detail=None):
    """Place a one-line description and an Info button in grid column 2.

    The button opens the full explanation. Nothing is added when the field
    has no help.
    """
    source = " ".join((help_text or "").split())
    full = " ".join((detail or help_text or "").split())
    if not full:
        return
    brief = brief_help(source or full)
    box = ttk.Frame(parent)
    ttk.Label(box, text=brief, wraplength=260, justify="left").pack(
        side="left", anchor="n"
    )
    ttk.Button(
        box,
        text="Info",
        width=5,
        command=lambda: messagebox.showinfo(
            title or "Parameter",
            full,
            parent=box.winfo_toplevel(),
        ),
    ).pack(side="left", padx=(6, 0), anchor="n")
    box.grid(row=row, column=2, sticky="nw", padx=(8, 0), pady=3)
