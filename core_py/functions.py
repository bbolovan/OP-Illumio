import argparse
import requests, json, time, threading, atexit
from datetime import datetime, timezone
from http.client import IncompleteRead, RemoteDisconnected
from requests.auth import HTTPBasicAuth
from urllib3.exceptions import ProtocolError
from Crypto.Cipher import AES
from Crypto import Random
import base64
import os
import shutil
import sys
import configparser
import getpass
import glob
import traceback
import json
import subprocess
import csv
import re

async_job_location = None #declare global variable


def _utc_timestamp():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_log_label_local = threading.local()


def current_log_label():
    """Label for the current thread, such as ``Thread 1``. Empty on the main thread."""
    return getattr(_log_label_local, "label", "") or ""


class use_log_label(object):
    """Prefix this thread's :func:`log` lines with ``label``. Empty clears it."""

    def __init__(self, label):
        self.label = label or ""
        self._had = False
        self._previous = ""

    def __enter__(self):
        self._had = hasattr(_log_label_local, "label")
        self._previous = getattr(_log_label_local, "label", "")
        if self.label:
            _log_label_local.label = self.label
        elif self._had:
            delattr(_log_label_local, "label")
        return self.label

    def __exit__(self, exc_type, exc, tb):
        if self._had:
            _log_label_local.label = self._previous
        elif hasattr(_log_label_local, "label"):
            delattr(_log_label_local, "label")
        return False


def current_query_window():
    """``(span, start, end)`` for the traffic query on this thread."""
    return getattr(_log_label_local, "window", None)


class use_query_window(object):
    """Remember this thread's traffic window for status lines."""

    def __init__(self, span, start, end):
        self.detail = (span or "", start or "", end or "")
        self._had = False
        self._previous = None

    def __enter__(self):
        self._had = hasattr(_log_label_local, "window")
        self._previous = getattr(_log_label_local, "window", None)
        _log_label_local.window = self.detail
        return self.detail

    def __exit__(self, exc_type, exc, tb):
        if self._had:
            _log_label_local.window = self._previous
        elif hasattr(_log_label_local, "window"):
            delattr(_log_label_local, "window")
        return False


def _heartbeat_label_token():
    label = current_log_label()
    return label.replace(" ", "-") if label else "-"


def _heartbeat_label_text(token):
    if not token or token == "-":
        return ""
    return token.replace("-", " ", 1)


def log(*args, **kwargs):
    """Print a UTC-timestamped message. Drop-in replacement for ``print``."""
    ts = _utc_timestamp()
    sep = kwargs.pop("sep", " ")
    flush = kwargs.pop("flush", True)
    text = sep.join(str(a) for a in args)
    label = current_log_label()
    if label:
        text = "{} {}".format(label, text) if text else label
    if text:
        print("[{}] {}".format(ts, text), flush=flush, **kwargs)
    else:
        print("[{}]".format(ts), flush=flush, **kwargs)

def _resolve_project_root():
    """Return the directory that anchors ``config_readonly/`` and ``results/``.

    Two execution modes are supported:

    * **Running from source** (``python py_scripts/foo.py`` or via the .sh/.bat
      launchers under ``execute/``). The module lives at
      ``<project-root>/core_py/functions.py``, so the project root is the
      parent of this file's directory.

    * **Running as a PyInstaller-frozen executable** (e.g. the Windows
      ``Events_PCE_Report_Daily.exe`` built via
      ``execute/Events_PCE_Report_Daily/build_exe.bat``). PyInstaller stamps
      ``sys.frozen = True`` and unpacks the source tree to a temp directory,
      so ``__file__`` here points *inside the bundle* -- not where the
      operator's editable ``config_readonly.cfg`` lives. Anchor to the directory of
      the .exe instead so the deployment layout
      ``<exe-dir>/{config_readonly,results}/`` works as designed.
    """
    if getattr(sys, 'frozen', False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


_PROJECT_ROOT = _resolve_project_root()
CONFIG_DIR = os.path.join(_PROJECT_ROOT, 'config_readonly')
CONFIG_FILE = os.path.join(CONFIG_DIR, 'config_readonly.cfg')
KEY_FILE = os.path.join(CONFIG_DIR, 'encryption_key.key')
RESULTS_DIR_ROOT = os.path.join(_PROJECT_ROOT, 'results')
# One folder every script can read. A download is copied here under a
# collection name, and --reuse-* picks the newest file in the script's
# own json/ directory or in this folder.
SHARED_JSON_DIR = os.path.join(RESULTS_DIR_ROOT, "shared")

# Second, fully standalone config for the privileged account used by the
# write/admin scripts in ``py_scripts_admin/``. Nothing is inherited from
# ``config_readonly/config_readonly.cfg``: the AES key lives base64-encoded inside each cfg's
# ``[Credentials] key`` option, so both files are self-contained.
ADMIN_CONFIG_DIR = os.path.join(_PROJECT_ROOT, 'config_admin')
ADMIN_CONFIG_FILE = os.path.join(ADMIN_CONFIG_DIR, 'config_admin.cfg')


def get_results_dir(script_file):
    """Return ``<project-root>/results/<script-basename>/`` and create it.

    Driver scripts in ``py_scripts/`` call this with ``__file__`` to keep their
    output files segregated by entry point. Example::

        RESULTS_DIR = get_results_dir(__file__)  # /…/results/async_labels/
    """
    script_name = os.path.splitext(os.path.basename(script_file))[0]
    results_dir = os.path.join(RESULTS_DIR_ROOT, script_name)
    os.makedirs(results_dir, exist_ok=True)
    return results_dir


# ---------------------------------------------------------------------------
# Run-unique output paths
#
# Several operators share one checkout and run the drivers at the same time.
# Every intermediate file therefore carries a per-run token so two runs can
# never read or overwrite each other's half-written JSON:
#
#     <basename>_<YYYYMMDD_HHMMSS>_<pid>.<ext>
#
# The pid matters as much as the timestamp: two operators starting in the
# same second are different processes, and the timestamp alone collides.
# The token is computed once at import so every file written by one run
# shares a stamp, which is also what makes ``--cleanup-temp`` and the
# ``--reuse-*`` "most recent file" lookup easy to reason about.
#
# Run-unique JSON is trimmed automatically: each logical name keeps only
# the two newest copies. CSV, XLS/XLSX, and JSON that is not run-unique
# (filters, schedules, collated snapshots) are left alone.

# Newest run-unique JSON copies to retain for one output name, including
# the file the current call is about to create.
JSON_VERSIONS_TO_KEEP = 2

# <stem>_<YYYYMMDD_HHMMSS>_<pid>.json, optional _N when one run asks twice.
_JSON_VERSION_RE = re.compile(
    r"^(?P<stem>.+)_(?P<ts>\d{8}_\d{6})_(?P<pid>\d+)(?:_(?P<extra>\d+))?\.json$",
    re.IGNORECASE,
)

RUN_TIMESTAMP = datetime.now().strftime("%Y%m%d_%H%M%S")
RUN_PID = os.getpid()
RUN_TOKEN = "{}_{}".format(RUN_TIMESTAMP, RUN_PID)

_RUN_UNIQUE_LOCK = threading.Lock()
# Paths already handed out by run_unique_path() in this process. Checking
# only os.path.exists() is not enough: worker threads can ask for the same
# basename before either of them has written anything.
_RUN_UNIQUE_ISSUED = set()

_RUN_TEMP_FILES = []
_RUN_TEMP_LOCK = threading.Lock()


def get_run_token():
    """Return this process's run token, ``<YYYYMMDD_HHMMSS>_<pid>``."""
    return RUN_TOKEN


def _split_basename(basename, ext):
    """Return ``(stem, ext)`` for ``basename`` which may carry an extension.

    ``config_readonly.cfg`` supplies bare filenames such as ``labels.json``; passing
    one straight through gives ``labels_<token>.json`` rather than
    ``labels.json_<token>``.
    """
    stem, found_ext = os.path.splitext(basename)
    if ext is None:
        ext = found_ext
    else:
        stem = basename if not found_ext else stem
        if ext and not ext.startswith("."):
            ext = "." + ext
    return stem, ext or ""


def _json_version_stem(filename):
    """Return the logical name of a run-unique JSON file, or ``None``."""
    match = _JSON_VERSION_RE.match(os.path.basename(filename))
    if not match:
        return None
    return match.group("stem")


def prune_old_json_versions(directory, stem, keep=JSON_VERSIONS_TO_KEEP):
    """Delete older run-unique JSON for ``stem``, leaving room for one new file.

    After this returns, at most ``keep - 1`` older copies of ``stem`` remain,
    plus any copies this process has already reserved. The caller then writes
    the new file, so the directory holds ``keep`` versions of that name.

    Only names shaped ``<stem>_<YYYYMMDD_HHMMSS>_<pid>.json`` are eligible.
    CSV, XLS/XLSX, and other JSON (filters, schedules, collated snapshots,
    a bare ``labels.json``) stay.
    """
    if keep < 1 or not stem or not directory:
        return []
    directory = os.path.normpath(directory)
    if not os.path.isdir(directory):
        return []

    issued_names = set()
    for path in _RUN_UNIQUE_ISSUED:
        if os.path.normpath(os.path.dirname(path)) != directory:
            continue
        if _json_version_stem(path) == stem:
            issued_names.add(os.path.basename(path))

    existing = []
    try:
        names = os.listdir(directory)
    except OSError:
        return []
    for name in names:
        if _json_version_stem(name) != stem:
            continue
        path = os.path.join(directory, name)
        if not os.path.isfile(path) or os.path.islink(path):
            continue
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            continue
        existing.append((mtime, path, name))

    on_disk_names = {item[2] for item in existing}
    reserved_on_disk = [item for item in existing if item[2] in issued_names]
    others = [item for item in existing if item[2] not in issued_names]
    pending = [name for name in issued_names if name not in on_disk_names]

    # ``keep`` includes the file this call is about to create.
    slots_for_others = keep - 1 - len(reserved_on_disk) - len(pending)
    if slots_for_others < 0:
        slots_for_others = 0
    others.sort(key=lambda item: (item[0], item[1]), reverse=True)

    removed = []
    for _mtime, path, _name in others[slots_for_others:]:
        try:
            os.remove(path)
        except FileNotFoundError:
            continue
        except OSError as exc:
            print(
                "WARNING: could not remove old JSON {}: {}".format(path, exc),
                flush=True,
            )
        else:
            removed.append(path)
            print(
                "Removed old JSON (keeping last {} versions): {}".format(
                    keep, path
                ),
                flush=True,
            )
    return removed


def run_unique_path(directory, basename, ext=None, token=None):
    """Return ``<directory>/<basename>_<token><ext>``, never overwriting.

    ``token`` defaults to this process's :data:`RUN_TOKEN`
    (``<YYYYMMDD_HHMMSS>_<pid>``). ``ext`` defaults to whatever extension
    ``basename`` already carries, so both ``('labels.json', None)`` and
    ``('labels', '.json')`` produce ``labels_<token>.json``.

    A ``_2``, ``_3``, ... suffix is appended if the path is somehow already
    taken (same basename requested twice in one run, or a leftover file).

    When ``ext`` is ``.json``, older run-unique copies of that name are
    removed so only :data:`JSON_VERSIONS_TO_KEEP` versions remain once the
    new file is written. Other extensions are not deleted.
    """
    stem, ext = _split_basename(basename, ext)
    stamp = RUN_TOKEN if token is None else token
    with _RUN_UNIQUE_LOCK:
        if ext.lower() == ".json":
            prune_old_json_versions(directory, stem)
        candidate = os.path.join(directory, "{}_{}{}".format(stem, stamp, ext))
        counter = 2
        while candidate in _RUN_UNIQUE_ISSUED or os.path.exists(candidate):
            candidate = os.path.join(
                directory, "{}_{}_{}{}".format(stem, stamp, counter, ext)
            )
            counter += 1
        _RUN_UNIQUE_ISSUED.add(candidate)
    return candidate


# Workload downloads share one reuse name so Workload Export (all workloads)
# and the Idle VEN report (managed workloads) see each other's newest file.
_WORKLOAD_JSON_NAMES = (
    "workloads.json",
    "idle_managed_workloads.json",
    "managed_workloads.json",
    "all_workloads.json",
)
_SHARED_JSON_CANONICAL = {
    "labels.json": "labels.json",
    "vens.json": "vens.json",
    "label_groups.json": "label_groups.json",
    "ip_lists.json": "ip_lists.json",
    "services.json": "services.json",
    "mapped_managed_workloads.json": "mapped_managed_workloads.json",
    "cmdb_workload_map.json": "cmdb_workload_map.json",
}
for _workload_name in _WORKLOAD_JSON_NAMES:
    _SHARED_JSON_CANONICAL[_workload_name] = "workloads.json"


def _logical_json_basename(basename):
    """``labels.json`` / ``labels`` / a run-unique path -> ``labels.json``."""
    name = os.path.basename(basename or "")
    stem = _json_version_stem(name)
    if stem:
        return stem + ".json"
    stem, ext = _split_basename(name, None)
    if not stem:
        return ""
    if ext.lower() != ".json":
        ext = ".json"
    return stem + ext


def shared_basename_for(basename):
    """Shared collection name for a saved JSON, or ``None`` when it is not shared."""
    logical = _logical_json_basename(basename).lower()
    return _SHARED_JSON_CANONICAL.get(logical)


def _collection_files(directory, basename):
    """Run-unique and bare copies of ``basename`` in ``directory``."""
    logical = _logical_json_basename(basename)
    stem, ext = _split_basename(logical, None)
    if not stem or not directory or not os.path.isdir(directory):
        return []
    found = []
    try:
        names = os.listdir(directory)
    except OSError:
        return []
    bare = stem + ext
    for name in names:
        path = os.path.join(directory, name)
        if not os.path.isfile(path) or os.path.islink(path):
            continue
        if _json_version_stem(name) == stem or name == bare:
            found.append(path)
    return found


def publish_shared_json(path, shared_dir=None):
    """Copy a saved collection JSON into the shared folder.

    The local file stays where the script wrote it. The copy uses the
    collection name (workload files all become ``workloads_<stamp>.json``)
    so a later reuse can see it. Unknown JSON is left alone.
    """
    if not path or not os.path.isfile(path):
        return None
    shared_name = shared_basename_for(path)
    if not shared_name:
        return None
    directory = SHARED_JSON_DIR if shared_dir is None else shared_dir
    source_dir = os.path.normpath(os.path.dirname(os.path.abspath(path)))
    if source_dir == os.path.normpath(os.path.abspath(directory)):
        return path
    os.makedirs(directory, exist_ok=True)
    match = _JSON_VERSION_RE.match(os.path.basename(path))
    shared_stem, shared_ext = _split_basename(shared_name, None)
    if match:
        dest_name = "{}_{}_{}".format(
            shared_stem, match.group("ts"), match.group("pid")
        )
        if match.group("extra"):
            dest_name = "{}_{}".format(dest_name, match.group("extra"))
        dest_name += shared_ext
    else:
        dest_name = shared_name
    dest = os.path.join(directory, dest_name)
    if not os.path.exists(dest):
        prune_old_json_versions(directory, shared_stem)
    shutil.copy2(path, dest)
    print("Shared JSON -> {}".format(dest), flush=True)
    return dest


def find_latest_collection(local_dir, basename, shared_dir=None):
    """Newest copy of this collection in ``local_dir`` or the shared folder.

    Workload names are one family. The newest ``workloads``, managed, or
    idle-managed file wins, whether it was saved by this script or copied
    into the shared folder by another.
    """
    directory = SHARED_JSON_DIR if shared_dir is None else shared_dir
    candidates = list(_collection_files(local_dir, basename))
    shared_name = shared_basename_for(basename)
    if shared_name:
        candidates.extend(_collection_files(directory, shared_name))
        if shared_name == "workloads.json":
            for alias in _WORKLOAD_JSON_NAMES:
                candidates.extend(_collection_files(local_dir, alias))
    if not candidates:
        return None
    return max(set(candidates), key=lambda item: (os.path.getmtime(item), item))


def last_collection_line(
    local_dir, basename, label, reuse_flag, shared_dir=None, reusing=False
):
    """One log line with the newest saved collection and when it was written.

    ``reusing`` is true when this run already passed the bare or explicit
    reuse flag. The hint to pass the flag is left off in that case.
    """
    path = find_latest_collection(local_dir, basename, shared_dir=shared_dir)
    if not path:
        return (
            "Last {} collection: none yet. A new download can be reused "
            "later with {}.".format(label, reuse_flag)
        )
    when = datetime.fromtimestamp(os.path.getmtime(path)).strftime(
        "%Y-%m-%d %H:%M:%S"
    )
    line = "Last {} collection: {} — {}".format(label, when, path)
    if reusing:
        return line + "."
    return line + ". Pass {} to reuse it.".format(reuse_flag)


def print_last_collection(
    local_dir, basename, label, reuse_flag, shared_dir=None, reusing=False
):
    """Print :func:`last_collection_line`."""
    print(
        last_collection_line(
            local_dir,
            basename,
            label,
            reuse_flag,
            shared_dir=shared_dir,
            reusing=reusing,
        ),
        flush=True,
    )


def find_latest_run_file(directory, basename):
    """Return the most recently modified run-unique ``basename`` in ``directory``.

    Backs the bare ``--reuse-workloads`` / ``--reuse-labels`` forms: once
    intermediate files are run-unique there is no fixed path to reuse, so the
    newest matching download is picked instead. Files written before the
    run-unique scheme (a plain ``workloads.json``) still match. Returns
    ``None`` when nothing matches.
    """
    stem, ext = _split_basename(basename, None)
    patterns = [
        os.path.join(directory, "{}_*{}".format(stem, ext)),
        os.path.join(directory, "{}{}".format(stem, ext)),
    ]
    candidates = []
    for pattern in patterns:
        for path in glob.glob(pattern):
            if os.path.isfile(path):
                candidates.append(path)
    if not candidates:
        return None
    return max(set(candidates), key=lambda path: (os.path.getmtime(path), path))


def track_temp_file(path):
    """Record ``path`` as an intermediate artifact created by this run.

    Only tracked paths are eligible for ``--cleanup-temp``. Tracking (rather
    than globbing a directory at the end of the run) is what keeps a
    concurrent operator's files safe.
    """
    if not path:
        return path
    with _RUN_TEMP_LOCK:
        if path not in _RUN_TEMP_FILES:
            _RUN_TEMP_FILES.append(path)
    return path


def tracked_temp_files():
    """Return this run's tracked intermediate paths, in creation order."""
    with _RUN_TEMP_LOCK:
        return list(_RUN_TEMP_FILES)


def cleanup_tracked_temp_files(enabled):
    """Delete the intermediate files this run created. Returns removed paths.

    A no-op unless ``enabled`` (``--cleanup-temp``). Never touches anything
    that was not passed to :func:`track_temp_file`, so files belonging to
    another operator's concurrent run are left alone.
    """
    if not enabled:
        return []
    with _RUN_TEMP_LOCK:
        paths = list(_RUN_TEMP_FILES)
        del _RUN_TEMP_FILES[:]

    print("-" * 72)
    if not paths:
        print("--cleanup-temp: this run created no intermediate files.")
        return []

    removed = []
    print("--cleanup-temp: removing {} intermediate file(s)".format(len(paths)))
    for path in paths:
        try:
            os.remove(path)
        except FileNotFoundError:
            print("  skipped (already gone): {}".format(path))
        except OSError as exc:
            print("  WARNING: could not remove {}: {}".format(path, exc))
        else:
            removed.append(path)
            print("  removed: {}".format(path))
    return removed


# ---------------------------------------------------------------------------
# Outbound HTTP proxy
#
# Corporate environments often require all PCE traffic to egress through a
# forward proxy. We treat proxy config as cross-cutting global state (just
# like ``ssl_verify`` would be in a cleaner world) so that helper signatures
# don't need a ``proxies`` kwarg threaded through every call site -- every
# outbound call goes through ``_request_with_retry``, which passes
# ``proxies=_PROXIES`` at call time.
#
# ``get_credentials_and_config()`` reads the ``[Proxy]`` section from
# ``config_readonly.cfg`` or ``config_admin.cfg`` and calls
# ``set_proxies(...)`` automatically, so driver scripts don't need to do
# anything special. Only authenticated callers from tests / REPL need to
# call ``set_proxies(build_proxies(...))`` themselves.
#
# Authentication: not supported by design (the spec explicitly excludes proxy
# passwords). If you need it later, embed creds in ``proxy_url`` -- ``requests``
# accepts ``http://user:pass@host:port`` -- but that lives outside the config
# file on purpose to avoid a second encryption surface.

# Empty-string values tell ``requests`` to use a direct connection and NOT fall
# back to HTTP(S)_PROXY from the environment. ``proxies=None`` / ``{}`` would
# still honor env proxies (sandbox, corporate laptop, CI), which breaks PCE
# calls when the config file has ``http_proxy=false``.
_NO_PROXIES = {"http": "", "https": ""}
_PROXIES = _NO_PROXIES  # dict like {"http": "...", "https": "..."}


def build_proxies(http_proxy_enabled, proxy_url, proxy_port):
    """Return a ``requests``-compatible ``proxies`` dict.

    Behavior:
      * ``http_proxy_enabled`` is False  -> direct connection (bypasses env proxies).
      * URL or port blank when enabled   -> prints a warning, direct connection.
      * URL missing a scheme             -> prepends ``http://`` (the common
        case for corporate forward proxies, which terminate HTTP and tunnel
        HTTPS over CONNECT on the same listener).

    The returned dict maps both ``"http"`` and ``"https"`` to the same proxy
    endpoint, which is what an Illumio PCE deployment behind a corporate
    forward proxy actually needs.
    """
    if not http_proxy_enabled:
        return dict(_NO_PROXIES)

    url = (proxy_url or "").strip()
    port = (str(proxy_port) if proxy_port is not None else "").strip()

    if not url or not port:
        print(
            "WARNING: http_proxy=true but proxy_url/proxy_port are blank "
            "(url={!r}, port={!r}); proxy disabled for this run.".format(url, port)
        )
        return dict(_NO_PROXIES)

    if "://" not in url:
        url = "http://" + url

    endpoint = "{}:{}".format(url.rstrip("/"), port)
    return {"http": endpoint, "https": endpoint}


def set_proxies(proxies):
    """Install the dict to use for every subsequent outbound ``requests`` call
    made through helpers in this module. Pass ``None`` or ``{}`` for direct
    (no proxy), which also bypasses HTTP(S)_PROXY from the environment."""
    global _PROXIES
    if not proxies:
        _PROXIES = dict(_NO_PROXIES)
    else:
        _PROXIES = proxies


def get_proxies():
    """Return the currently-installed proxies dict."""
    return _PROXIES


# Transient network errors worth retrying (connection reset, proxy blips, etc.).
_TRANSIENT_REQUEST_EXCEPTIONS = (
    requests.exceptions.ConnectionError,
    requests.exceptions.Timeout,
    requests.exceptions.ChunkedEncodingError,
    ConnectionResetError,
    BrokenPipeError,
    ConnectionAbortedError,
    ProtocolError,
    IncompleteRead,
    RemoteDisconnected,
)


def _is_timeout_error(exc):
    """True for read/connect timeouts, including urllib3 wrapped in ConnectionError."""
    if isinstance(exc, requests.exceptions.Timeout):
        return True
    text = str(exc).lower()
    return "timed out" in text or "timeout" in text or "read timeout" in text


# Default retry budget for transient connection failures (8 total attempts).
# Wait between attempts doubles from DEFAULT_HTTP_RETRY_DELAY_SEC
# (5s, 10s, 20s, 40s, 80s, 160s, 320s).
# A script can raise this for its own run with use_http_retry_attempts().
DEFAULT_HTTP_RETRIES = 8
DEFAULT_HTTP_RETRY_DELAY_SEC = 5
_http_retry_local = threading.local()


def http_retry_attempts(explicit=None):
    """Retry budget for one API call.

    An explicit count wins. Otherwise a script-run override wins. Otherwise
    the process default of 8 is used.
    """
    if explicit is not None:
        return int(explicit)
    override = getattr(_http_retry_local, "attempts", None)
    if override is not None:
        return int(override)
    return DEFAULT_HTTP_RETRIES


class use_http_retry_attempts(object):
    """Use ``attempts`` for API retries on this thread. ``None`` leaves the default."""

    def __init__(self, attempts):
        self.attempts = attempts
        self._had = False
        self._previous = None

    def __enter__(self):
        self._had = hasattr(_http_retry_local, "attempts")
        self._previous = getattr(_http_retry_local, "attempts", None)
        if self.attempts is None:
            if self._had:
                delattr(_http_retry_local, "attempts")
        else:
            _http_retry_local.attempts = int(self.attempts)
        return http_retry_attempts()

    def __exit__(self, exc_type, exc, tb):
        if self._had:
            _http_retry_local.attempts = self._previous
        elif hasattr(_http_retry_local, "attempts"):
            delattr(_http_retry_local, "attempts")
        return False


_http_status_local = threading.local()


def _notify_http_status(value):
    """Tell the current thread's traffic-query listener about this HTTP result."""
    text = str(value or "").strip()
    if not text:
        return
    callback = getattr(_http_status_local, "callback", None)
    if not callback:
        return
    try:
        callback(text)
    except Exception:
        pass


def _notify_query_phase(phase):
    """Tell the current thread's traffic-query listener about this Explorer stage."""
    text = str(phase or "").strip()
    if not text:
        return
    callback = getattr(_http_status_local, "phase_callback", None)
    if not callback:
        return
    try:
        callback(text)
    except Exception:
        pass


class use_http_status_callback(object):
    """Receive HTTP codes and Explorer stages on this thread (window workers)."""

    def __init__(self, callback, on_phase=None):
        self.callback = callback
        self.on_phase = on_phase
        self._had = False
        self._previous = None
        self._had_phase = False
        self._previous_phase = None

    def __enter__(self):
        self._had = hasattr(_http_status_local, "callback")
        self._previous = getattr(_http_status_local, "callback", None)
        self._had_phase = hasattr(_http_status_local, "phase_callback")
        self._previous_phase = getattr(_http_status_local, "phase_callback", None)
        _http_status_local.callback = self.callback
        _http_status_local.phase_callback = self.on_phase
        return self

    def __exit__(self, exc_type, exc, tb):
        if self._had:
            _http_status_local.callback = self._previous
        elif hasattr(_http_status_local, "callback"):
            delattr(_http_status_local, "callback")
        if self._had_phase:
            _http_status_local.phase_callback = self._previous_phase
        elif hasattr(_http_status_local, "phase_callback"):
            delattr(_http_status_local, "phase_callback")
        return False

# HTTP 429 (Too Many Requests) on sync GETs and async job initiation.
# Prefers the response Retry-After header; otherwise linear backoff
# from this base (5s, 10s, 15s, ...). 10 retries matches the VEN helpers.
DEFAULT_429_RETRIES = 10
DEFAULT_429_BASE_DELAY_SEC = 5.0

# Max idle time per HTTP attempt (connect or read). On timeout the request
# is retried with the same budget as connection resets.
# Sync helpers (getAPI / postAPI / putAPI / auth) default to 1 minute;
# async initiation (getAsyncAPI / postAsyncAPI) defaults to 20 minutes.
# Pass timeout= to override; timeout=0 disables (old hang-forever behaviour).
# Existing scripts do not need to change.
DEFAULT_SYNC_TIMEOUT_SEC = 60
DEFAULT_ASYNC_TIMEOUT_SEC = 20 * 60
# Async result-file downloads (e.g. events datafiles) can be large.
DEFAULT_DOWNLOAD_TIMEOUT_SEC = 10 * 60
# A datafile GET can return HTTP 200 while the file is still being written.
# The body then ends inside a JSON string. Re-read that same URL before
# failing the collection. A later run starts a new job and a new file.
TRUNCATED_JSON_RETRIES = 3
TRUNCATED_JSON_DELAY_SEC = 5.0
TRUNCATED_JSON_MIN_BYTES = 64 * 1024
# "still running" line while one HTTP call is in flight.
HTTP_HEARTBEAT_INTERVAL_SEC = 30
# How often a running Explorer traffic job is asked for its status.
TRAFFIC_STATUS_POLL_SEC = 30


def parse_timeout_seconds(value):
    """Argparse type: seconds for an HTTP idle timeout. ``0`` disables."""
    try:
        seconds = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "invalid timeout {!r}; expected seconds (e.g. 60)".format(value)
        )
    if seconds < 0:
        raise argparse.ArgumentTypeError(
            "timeout must be >= 0 (0 disables the limit)"
        )
    if seconds == int(seconds):
        return int(seconds)
    return seconds


def add_timeout_arguments(parser):
    """Add ``--sync-timeout``, ``--async-timeout``, ``--download-timeout``."""
    parser.add_argument(
        "--sync-timeout",
        type=parse_timeout_seconds,
        default=DEFAULT_SYNC_TIMEOUT_SEC,
        metavar="SECONDS",
        dest="sync_timeout",
        help=(
            "max idle time in seconds for each sync GET "
            "(job-status polls and other sync calls; default: %(default)s). "
            "On timeout the request is retried. 0 disables the limit."
        ),
    )
    parser.add_argument(
        "--async-timeout",
        type=parse_timeout_seconds,
        default=DEFAULT_ASYNC_TIMEOUT_SEC,
        metavar="SECONDS",
        dest="async_timeout",
        help=(
            "max idle time in seconds for async job initiation "
            "(default: %(default)s). On timeout the request is retried. "
            "0 disables the limit."
        ),
    )
    parser.add_argument(
        "--download-timeout",
        type=parse_timeout_seconds,
        default=DEFAULT_DOWNLOAD_TIMEOUT_SEC,
        metavar="SECONDS",
        dest="download_timeout",
        help=(
            "max idle time in seconds for the async result-file download "
            "(default: %(default)s). On timeout the request is retried. "
            "0 disables the limit."
        ),
    )
    return parser


def add_cleanup_arguments(parser):
    """Add ``--cleanup-temp`` (opt-in; temp files are kept by default)."""
    parser.add_argument(
        "--cleanup-temp",
        action="store_true",
        default=False,
        dest="cleanup_temp",
        help=(
            "delete the intermediate JSON files this run created (the "
            "run-unique async downloads) when the run finishes. Only this "
            "run's own files are removed, never another operator's and never "
            "a final report. Default: off. Older JSON versions are already "
            "trimmed automatically to the last two copies of each name; "
            "CSV and Excel files are not trimmed."
        ),
    )
    return parser


def _normalize_timeout(timeout, default):
    """Resolve a timeout value for ``requests``.

    ``None`` -> ``default``. ``0`` / ``False`` -> no timeout (opt out).
    """
    if timeout is None:
        return default
    if timeout == 0 or timeout is False:
        return None
    return float(timeout)


def _format_elapsed(seconds):
    seconds = int(max(0, seconds))
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    return "{}h {:02d}m {:02d}s".format(hours, minutes, secs)


# Persistent child process that prints HTTP heartbeats. A thread in *this*
# interpreter often cannot run while ``requests`` is blocked in DNS / SSL
# (those calls can hold the GIL), so the user would never see a heartbeat
# on the exact hung request they care about. The child has its own GIL.
_HEARTBEAT_WATCHDOG = None
_HEARTBEAT_WATCHDOG_LOCK = threading.Lock()
_HEARTBEAT_ATEXIT_REGISTERED = False

# Runs in the watchdog process only. Reads START/STOP lines on stdin; a
# daemon thread prints while a request is marked active.
_HEARTBEAT_WATCHDOG_PY = r"""
import sys
import threading
import time
from datetime import datetime, timezone

interval = float(sys.argv[1])
lock = threading.Lock()
state = {
    "on": False,
    "method": "",
    "url": "",
    "label": "",
    "attempt": 0,
    "max_retries": 0,
    "t0": 0.0,
}


def _fmt(seconds):
    seconds = int(max(0, seconds))
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    return "{}h {:02d}m {:02d}s".format(hours, minutes, secs)


def ticker():
    while True:
        time.sleep(interval)
        with lock:
            if not state["on"]:
                continue
            elapsed = _fmt(time.monotonic() - state["t0"])
            method = state["method"]
            url = state["url"]
            label = state["label"]
            attempt = state["attempt"]
            max_retries = state["max_retries"]
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        who = (label + " ") if label else ""
        print(
            "[{}] {}  still running {} {} (running {}, attempt {}/{})".format(
                ts, who, method, url, elapsed, attempt, max_retries
            ),
            flush=True,
        )


threading.Thread(target=ticker, daemon=True).start()
for line in sys.stdin:
    line = line.rstrip("\n")
    with lock:
        if line == "STOP":
            state["on"] = False
        elif line.startswith("START "):
            _cmd, attempt, max_retries, method, label, url = line.split(" ", 5)
            state["on"] = True
            state["attempt"] = int(attempt)
            state["max_retries"] = int(max_retries)
            state["method"] = method
            state["label"] = "" if label == "-" else label.replace("-", " ", 1)
            state["url"] = url
            state["t0"] = time.monotonic()
"""


class _HeartbeatStop(object):
    """Same ``.set()`` API as ``threading.Event`` so callers stay unchanged."""

    def __init__(self, proc=None, event=None):
        self._proc = proc
        self._event = event

    def set(self):
        if self._event is not None:
            self._event.set()
            return
        proc = self._proc
        if proc is None or proc.poll() is not None or proc.stdin is None:
            return
        try:
            proc.stdin.write("STOP\n")
            proc.stdin.flush()
        except Exception:
            pass


def _stop_heartbeat_watchdog():
    global _HEARTBEAT_WATCHDOG
    proc = _HEARTBEAT_WATCHDOG
    _HEARTBEAT_WATCHDOG = None
    if proc is None:
        return
    try:
        if proc.stdin:
            proc.stdin.close()
    except Exception:
        pass
    try:
        proc.terminate()
        proc.wait(timeout=2)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _ensure_heartbeat_watchdog():
    """Start (or reuse) the heartbeat child. ``None`` means use a thread."""
    global _HEARTBEAT_WATCHDOG, _HEARTBEAT_ATEXIT_REGISTERED
    if getattr(sys, "frozen", False):
        return None
    with _HEARTBEAT_WATCHDOG_LOCK:
        if _HEARTBEAT_WATCHDOG is not None and _HEARTBEAT_WATCHDOG.poll() is None:
            return _HEARTBEAT_WATCHDOG
        try:
            _HEARTBEAT_WATCHDOG = subprocess.Popen(
                [
                    sys.executable,
                    "-u",
                    "-c",
                    _HEARTBEAT_WATCHDOG_PY,
                    str(HTTP_HEARTBEAT_INTERVAL_SEC),
                ],
                stdin=subprocess.PIPE,
                stdout=None,
                stderr=None,
                text=True,
                bufsize=1,
                close_fds=True,
            )
        except Exception as exc:
            log(
                "WARNING: HTTP heartbeat process failed to start ({}); "
                "falling back to an in-process thread.".format(exc),
                flush=True,
            )
            _HEARTBEAT_WATCHDOG = None
            return None
        if not _HEARTBEAT_ATEXIT_REGISTERED:
            atexit.register(_stop_heartbeat_watchdog)
            _HEARTBEAT_ATEXIT_REGISTERED = True
        return _HEARTBEAT_WATCHDOG


def _start_thread_heartbeat(method, url, attempt, max_retries, interval, label=""):
    stop = threading.Event()
    started = time.monotonic()
    who = (label + " ") if label else ""

    def _run():
        while not stop.wait(interval):
            elapsed = _format_elapsed(time.monotonic() - started)
            print(
                "[{}] {}  still running {} {} (running {}, attempt {}/{})".format(
                    _utc_timestamp(),
                    who,
                    method,
                    url,
                    elapsed,
                    attempt,
                    max_retries,
                ),
                flush=True,
            )

    threading.Thread(target=_run, name="http-heartbeat", daemon=True).start()
    return _HeartbeatStop(event=stop)


def _start_request_heartbeat(method, url, attempt, max_retries, interval=HTTP_HEARTBEAT_INTERVAL_SEC):
    """Print elapsed time every ``interval`` seconds until ``.set()``.

    First message appears after ``interval`` so fast calls stay quiet.
    Uses a child process so heartbeats still print if this interpreter is
    blocked in DNS/SSL (GIL held). Frozen binaries fall back to a thread.
    """
    label = _heartbeat_label_text(_heartbeat_label_token())
    token = _heartbeat_label_token()
    proc = _ensure_heartbeat_watchdog()
    if proc is None or proc.stdin is None:
        return _start_thread_heartbeat(
            method, url, attempt, max_retries, interval, label
        )
    try:
        proc.stdin.write(
            "START {} {} {} {} {}\n".format(
                attempt, max_retries, method, token, url
            )
        )
        proc.stdin.flush()
    except Exception:
        return _start_thread_heartbeat(
            method, url, attempt, max_retries, interval, label
        )
    return _HeartbeatStop(proc=proc)


def _request_with_retry(
    method,
    url,
    headers,
    username=None,
    password=None,
    ssl_verify=True,
    json_payload=None,
    max_retries=None,
    retry_delay=DEFAULT_HTTP_RETRY_DELAY_SEC,
    timeout=None,
):
    """Issue an HTTP request, retrying transient connection failures.

    Logs each failed attempt and retries up to ``max_retries`` total tries.
    The wait after attempt N is ``retry_delay * 2**(N-1)`` seconds (5s, 10s,
    20s, … with the default base). The response body is fully read before
    returning so a connection reset mid-download is retried here rather than
    later at ``.json()`` / ``.text``.

    ``timeout`` is seconds for both connect and read (requests idle timeout).
    ``None`` uses :data:`DEFAULT_SYNC_TIMEOUT_SEC`. ``0`` disables the limit.
    A timeout counts as a transient error and is retried.

    While a request is in flight, a heartbeat line is printed every
    :data:`HTTP_HEARTBEAT_INTERVAL_SEC` seconds so a long wait is visible.
    """
    auth = HTTPBasicAuth(username, password) if username is not None else None
    last_exc = None
    method = method.upper()
    max_retries = http_retry_attempts(max_retries)
    resolved_timeout = _normalize_timeout(timeout, DEFAULT_SYNC_TIMEOUT_SEC)
    for attempt in range(1, max_retries + 1):
        stop_heartbeat = None
        try:
            request_kwargs = {
                "url": url,
                "headers": headers,
                "auth": auth,
                "verify": ssl_verify,
                "proxies": get_proxies(),
                "timeout": resolved_timeout,
            }
            if json_payload is not None:
                request_kwargs["json"] = json_payload
            stop_heartbeat = _start_request_heartbeat(
                method, url, attempt, max_retries
            )
            response = requests.request(method, **request_kwargs)
            # Force-download the body now so later .json()/.text cannot hit a
            # connection reset that this loop would have retried.
            response.content
            _notify_http_status(getattr(response, "status_code", None))
            return response
        except _TRANSIENT_REQUEST_EXCEPTIONS as exc:
            last_exc = exc
            kind = "Timeout" if _is_timeout_error(exc) else "Connection error"
            _notify_http_status("timeout" if _is_timeout_error(exc) else "connection error")
            limit = (
                "{}s".format(int(resolved_timeout))
                if resolved_timeout
                else "none"
            )
            if attempt >= max_retries:
                log(
                    "{} on {} {} (timeout={}, attempt {}/{}): {} -- "
                    "giving up".format(
                        kind, method, url, limit, attempt, max_retries, exc
                    )
                )
                break
            delay = retry_delay * (2 ** (attempt - 1))
            log(
                "{} on {} {} (timeout={}, attempt {}/{}): {} -- "
                "retrying in {}s".format(
                    kind,
                    method,
                    url,
                    limit,
                    attempt,
                    max_retries,
                    exc,
                    delay,
                )
            )
            time.sleep(delay)
        finally:
            if stop_heartbeat is not None:
                stop_heartbeat.set()
    raise last_exc


def _request_get_with_retry(
    url,
    headers,
    username,
    password,
    ssl_verify,
    max_retries=None,
    retry_delay=DEFAULT_HTTP_RETRY_DELAY_SEC,
    timeout=None,
):
    """``GET`` with retries on connection resets / timeouts."""
    return _request_with_retry(
        "GET",
        url,
        headers,
        username,
        password,
        ssl_verify,
        max_retries=max_retries,
        retry_delay=retry_delay,
        timeout=timeout,
    )


def get_credentials():
    """Get username and password from user input."""
    import getpass
    username = input("Enter your username: ")
    password = getpass.getpass("Enter your password: ")
    return username, password

def generate_key():
    """Generate and save an encryption key."""
    key = Random.new().read(AES.block_size)
    with open(KEY_FILE, 'wb') as key_file:
        key_file.write(key)

def load_key():
    """Load the encryption key."""
    if not os.path.exists(KEY_FILE):
        generate_key()
    with open(KEY_FILE, 'rb') as key_file:
        return key_file.read()



def encrypt(message, key):
    message = pad(message)
    iv = Random.new().read(AES.block_size)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return iv + cipher.encrypt(message)

def decrypt(ciphertext, key):
    iv = ciphertext[:AES.block_size]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    plaintext = cipher.decrypt(ciphertext[AES.block_size:])
    return plaintext.rstrip(b"\0")


def pad(s):
    """PKCS#7-style padding. Accepts ``str`` (encoded as UTF-8) or ``bytes`` and
    always returns ``bytes`` suitable for the AES block cipher."""
    if isinstance(s, str):
        s = s.encode("utf-8")
    block_size = AES.block_size
    padding = block_size - len(s) % block_size
    return s + bytes([padding]) * padding


def unpad(s):
    """Remove PKCS#7-style padding from ``bytes``.

    In Python 3, indexing into ``bytes`` already returns an ``int`` so we no
    longer need ``ord()``.
    """
    if not s:
        return s
    return s[:-s[-1]]

def encrypt_credentials(username, password):
    """Encrypt and store credentials."""
    key = Random.new().read(32)

    iv = Random.new().read(AES.block_size)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    encrypted_username = iv + cipher.encrypt(pad(username))

    iv = Random.new().read(AES.block_size)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    encrypted_password = iv + cipher.encrypt(pad(password))

    config = configparser.ConfigParser()
    config.add_section('Credentials')
    config.set('Credentials', 'key', base64.b64encode(key).decode('ascii'))
    config.set('Credentials', 'username', base64.b64encode(encrypted_username).decode('ascii'))
    config.set('Credentials', 'password', base64.b64encode(encrypted_password).decode('ascii'))

    with open('credentials.cfg', 'w') as f:
        config.write(f)

def decrypt_credentials():
    """Retrieve and decrypt stored credentials."""
    config = configparser.ConfigParser()
    config.read(CONFIG_FILE)

    try:
        key = base64.b64decode(config.get('Credentials', 'key'))
        encrypted_username = base64.b64decode(config.get('Credentials', 'username'))
        encrypted_password = base64.b64decode(config.get('Credentials', 'password'))

        iv = encrypted_username[:AES.block_size]
        cipher = AES.new(key, AES.MODE_CBC, iv)
        username = unpad(cipher.decrypt(encrypted_username[AES.block_size:])).decode('utf-8')

        iv = encrypted_password[:AES.block_size]
        cipher = AES.new(key, AES.MODE_CBC, iv)
        password = unpad(cipher.decrypt(encrypted_password[AES.block_size:])).decode('utf-8')

        return username, password

    except (configparser.NoSectionError, configparser.NoOptionError) as e:
        print("Error reading credentials from {}: {}".format(CONFIG_FILE, e))
        print("Please ensure credentials are stored in {}".format(CONFIG_FILE))
        return None, None



def getSessionAuthToken(url, username, password, ssl_verify):
    """Function to authenticate and retrieve the session auth token."""
    try:
        headers = {
            'Accept': 'application/json',
            'Content-Type': 'application/json'
        }

        print("\nDebug Authentication Info:")
        print("URL:", url)
        print("Username:", username)
        
        response = _request_with_retry(
            "POST", url, headers, username, password, ssl_verify
        )
        
        # Changed to check for any successful status code (2xx range)
        if not 200 <= response.status_code < 300:
            print("\nAuthentication failed:")
            print("Status code:", response.status_code)
            print("Response:", response.text)
            return None

        try:
            response_json = response.json()
            auth_token = response_json.get("auth_token")
            
            if not auth_token:
                print("No auth token found in response")
                return None
                
            return auth_token
            
        except ValueError as e:
            print("\nError parsing JSON response:", str(e))
            return None
            
    except (requests.exceptions.RequestException,) + _TRANSIENT_REQUEST_EXCEPTIONS as e:
        print("\nError during authentication request:", str(e))
        return None
    except Exception as e:
        print("\nUnexpected error:", str(e))
        return None





def loginSessionAuthToken(url, session_auth_token, ssl_verify):
    """
    Function to authenticate using the previously generated session auth token.
    
    Parameters:
    - url (str): The API endpoint URL for authentication.
    - session_auth_token (str): Previously generated session auth token.
    - ssl_verify (boolean): True or False - True does SSL verification, False disables SSL verification.
    
    Returns:
    - json that contains user information and session token, or error message in case of failure.
    """
    headers = {
        "Authorization": "Token token={}".format(session_auth_token)
    }
    
    try:
        response = _request_with_retry(
            "POST", url, headers, ssl_verify=ssl_verify
        )
        
        # Check if the request was successful
        if response.status_code == 200:
            # Parse and return the JSON response
            return response.json()
        else:
            return {"error": "Request failed with status code {}".format(response.status_code)}
    
    except (requests.exceptions.RequestException,) + _TRANSIENT_REQUEST_EXCEPTIONS as e:
        return {"error": str(e)}

def getLoginInfo(url, session_auth, ssl_verify):
    """Get login information using session auth token."""
    if not session_auth:
        print("Error: No session auth token provided")
        return None
        
    try:
        headers = {
            'Accept': 'application/json',
            'Authorization': 'Token token={}'.format(session_auth)
        }
        
        response = _request_with_retry(
            "GET", url, headers, ssl_verify=ssl_verify
        )

        if response.status_code == 200:
            return response.json()
        else:
            print("Login info request failed. Status code:", response.status_code)
            print("Response:", response.text)
            return None
            
    except (requests.exceptions.RequestException,) + _TRANSIENT_REQUEST_EXCEPTIONS as e:
        print("Error getting login info:", str(e))
        return None


def parseLoginInfo(user_login_json):
    # Extract the username and session_token from the json response
    username = user_login_json.get('auth_username', 'N/A')
    session_token = user_login_json.get('session_token', 'N/A')

    return username, session_token    








def _retry_after_seconds(response, attempt, base_delay=DEFAULT_429_BASE_DELAY_SEC):
    """Seconds to wait after HTTP 429. Prefers ``Retry-After``, else linear backoff."""
    retry_after = response.headers.get("Retry-After") if response is not None else None
    if retry_after:
        try:
            return float(retry_after)
        except (TypeError, ValueError):
            pass
    return base_delay * attempt


def _wait_or_raise_http_429(
    response,
    attempt,
    max_retries,
    url,
    method="GET",
    base_delay=DEFAULT_429_BASE_DELAY_SEC,
):
    """Sleep after HTTP 429, or raise once ``attempt`` exceeds ``max_retries``.

    ``attempt`` is 1-based (first 429 is attempt 1). Callers increment before
    calling. Exhausted retries log a snippet and ``raise_for_status``.
    """
    if attempt > max_retries:
        log(
            "{} {} failed with HTTP 429 after {} retries".format(
                method, url, max_retries
            )
        )
        log("Response body (first 500 chars): {}".format(response.text[:500]))
        response.raise_for_status()

    delay = _retry_after_seconds(response, attempt, base_delay)
    log(
        "HTTP 429 Too Many Requests for {} -- waiting {:.1f}s "
        "then retry ({}/{})".format(url, delay, attempt, max_retries)
    )
    time.sleep(delay)


def getAPI(url, headers, username, password, ssl_verify, timeout=None, max_retries=None):
    """
    Run a GET request with HTTP basic auth and return the parsed JSON body.

    Raises ``requests.HTTPError`` for non-2xx responses (after printing a
    short diagnostic), and re-raises ``ValueError`` for non-JSON bodies (also
    after printing a snippet of the response). Transient connection failures
    (reset, timeout, etc.) are retried for the API-call attempt budget,
    with doubling waits before giving up.

    HTTP 429 is retried up to :data:`DEFAULT_429_RETRIES` times. Prefers the
    response ``Retry-After`` header; otherwise uses linear backoff from
    :data:`DEFAULT_429_BASE_DELAY_SEC` (5s, 10s, 15s, ...). This covers
    async job-status polls (``/jobs/<uuid>``) and result-file downloads.

    A large HTTP 200 whose JSON stops at the end of the body is re-read
    :data:`TRUNCATED_JSON_RETRIES` times. That is the datafile still being
    written, or a proxy that closed after a short copy. A small or mid-file
    JSON error is returned immediately.

    ``timeout`` is optional seconds (default :data:`DEFAULT_SYNC_TIMEOUT_SEC`).
    ``0`` disables the limit. Timeouts are retried like connection resets.
    ``max_retries`` overrides the default connection-retry budget when set.
    """
    retries = http_retry_attempts(max_retries)
    attempt = 0
    short_reads = 0
    while True:
        response = _request_get_with_retry(
            url,
            headers,
            username,
            password,
            ssl_verify,
            timeout=timeout,
            max_retries=retries,
        )

        if response.status_code == 429:
            attempt += 1
            _wait_or_raise_http_429(
                response, attempt, DEFAULT_429_RETRIES, url
            )
            continue

        if not response.ok:
            log("GET {} failed with HTTP {}".format(url, response.status_code))
            log("Response body (first 500 chars): {}".format(response.text[:500]))
            response.raise_for_status()

        try:
            return response.json()
        except ValueError as exc:
            if _schedule_truncated_json_retry(url, response, exc, short_reads):
                short_reads += 1
                continue
            _log_json_body_error(url, response, exc)
            raise


def getAsyncAPI(url, headers, username, password, ssl_verify, timeout=None):
    """
    Run a GET request that initiates an Illumio async collection.

    Returns the raw ``requests.Response`` object so callers can inspect the
    ``Location`` / ``Retry-After`` headers (use :func:`_validate_async_initiation`
    to do that safely). Transient connection failures are retried.

    HTTP 429 is retried the same way as :func:`getAPI` (``Retry-After`` or
    linear backoff) so a rate-limited ``Prefer: respond-async`` GET does
    not fail the collection immediately.

    ``timeout`` is optional seconds (default :data:`DEFAULT_ASYNC_TIMEOUT_SEC`,
    20 minutes). ``0`` disables the limit. Timeouts are retried like
    connection resets.
    """
    if timeout is None:
        timeout = DEFAULT_ASYNC_TIMEOUT_SEC
    attempt = 0
    while True:
        response = _request_get_with_retry(
            url, headers, username, password, ssl_verify, timeout=timeout
        )
        if response.status_code == 429:
            attempt += 1
            _wait_or_raise_http_429(
                response, attempt, DEFAULT_429_RETRIES, url
            )
            continue
        return response


def _parse_duplicate_async_job_location(response):
    """Extract ``/orgs/<org>/jobs/<uuid>`` from a 409 ``duplicate_async_jobs`` body.

    Illumio returns JSON like::

        {
          "token": "duplicate_async_jobs",
          "message": "Duplicate async job already in progress/queued with uuid: <uuid>"
        }

    Returns the job href path, or ``None`` if the body cannot be parsed.
    """
    if response.status_code != 409:
        return None

    try:
        body = response.json()
    except ValueError:
        return None

    # Some endpoints wrap the error in a one-element list.
    if isinstance(body, list) and body:
        body = body[0]
    if not isinstance(body, dict):
        return None

    token = (body.get("token") or "").strip()
    message = body.get("message") or ""
    if token and token != "duplicate_async_jobs":
        if "duplicate async job" not in message.lower():
            return None

    match = re.search(
        r"uuid:\s*([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12})",
        message,
    )
    if not match:
        match = re.search(
            r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
            r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12})",
            message,
        )
    if not match:
        return None
    job_uuid = match.group(1)

    org_match = re.search(r"/orgs/(\d+)", response.url or "")
    if not org_match:
        return None
    return "/orgs/{}/jobs/{}".format(org_match.group(1), job_uuid)


def _validate_async_initiation(response, endpoint_label, default_retry_after=5):
    """Validate the response from an Illumio async-initiation call.

    Illumio responds to ``Prefer: respond-async`` with HTTP 202 and a
    ``Location`` header pointing to the async job.

    HTTP 409 with ``token: duplicate_async_jobs`` means an identical async
    job is already queued/running -- we parse the UUID from the message and
    return that job's Location so callers can wait on it instead of failing.

    Returns ``(location, retry_after)`` on success.
    """
    if response.status_code == 409:
        location = _parse_duplicate_async_job_location(response)
        if location:
            print(
                "Async {} got HTTP 409 duplicate_async_jobs -- "
                "following existing job {}".format(endpoint_label, location)
            )
            print(
                "  Response body (first 500 chars): {}".format(response.text[:500])
            )
            return location, default_retry_after
        print("Async {} request returned HTTP 409 but no job UUID was found.".format(
            endpoint_label
        ))
        print("  Request URL: {}".format(response.url))
        print(
            "  Response body (first 500 chars): {}".format(response.text[:500])
        )
        response.raise_for_status()

    if response.status_code != 202:
        print("Async {} request did not return HTTP 202.".format(endpoint_label))
        print("  Request URL: {}".format(response.url))
        print("  Status code: {}".format(response.status_code))
        print(
            "  Response body (first 500 chars): {}".format(response.text[:500])
        )
        response.raise_for_status()
        raise RuntimeError(
            "Expected HTTP 202 from async {} endpoint, got {}".format(
                endpoint_label, response.status_code
            )
        )

    location = response.headers.get("Location")
    if not location:
        print(
            "Async {} accepted (202) but no Location header was returned.".format(
                endpoint_label
            )
        )
        print("  Response headers: {}".format(dict(response.headers)))
        raise RuntimeError(
            "Missing Location header in async {} response".format(endpoint_label)
        )

    retry_after = response.headers.get("Retry-After")
    try:
        retry_after = int(retry_after) if retry_after is not None else default_retry_after
    except (TypeError, ValueError):
        retry_after = default_retry_after

    return location, retry_after


def postAsyncAPI(url, headers, payload, username, password, ssl_verify, timeout=None):
    """
    Function to run POST API with headers once user is authenticated.

    Transient connection failures (reset, timeout, etc.) are retried for the
    API-call attempt budget, with doubling waits before giving up.

    ``timeout`` is optional seconds (default :data:`DEFAULT_ASYNC_TIMEOUT_SEC`).
    ``0`` disables the limit.
    """
    global async_job_status
    global async_job_href
    
    if timeout is None:
        timeout = DEFAULT_ASYNC_TIMEOUT_SEC
    try:
        response = _request_with_retry(
            "POST",
            url,
            headers,
            username,
            password,
            ssl_verify,
            json_payload=payload,
            timeout=timeout,
        )
        
        # Check if the request was successful
        response.raise_for_status()
        
        # Parse response body
        try:
            response_data = response.json()
            async_job_status = response_data.get('status')
            async_job_href = response_data.get('href')
            return response_data  # Return the parsed JSON instead of response object
        except ValueError as e:
            print("Error decoding JSON response: %s" % str(e))
            print("Response content: %s" % response.text)
            return {'status': 'error', 'error': 'JSON decode failed'}
            
    except (requests.exceptions.RequestException,) + _TRANSIENT_REQUEST_EXCEPTIONS as e:
        print("Error making request: %s" % str(e))
        response = getattr(e, "response", None)
        if response is not None:
            body = getattr(response, "text", "") or ""
            if body:
                print(body[:2000])
        return {'status': 'error', 'error': str(e)}


def getAllLabelsAPI (session_login_username,login_session_token,pce_fqdn,pce_port,api_version,org_id,api_labels_url,ssl_verify, timeout=None, max_retries=None):
    
    headers = {
        "Accept": "application/json",
        "Authorization": "{}:{}".format(session_login_username,login_session_token)
    }
    labels_url = "{}:{}/{}/{}/{}".format(pce_fqdn,pce_port,api_version,org_id,api_labels_url)
    #Call API function with all needed parameters
    json_response = getAPI(
        labels_url,
        headers,
        session_login_username,
        login_session_token,
        ssl_verify,
        timeout=timeout,
        max_retries=max_retries,
    )
    return json_response


def getAllIPListsAPI(
    session_login_username,
    login_session_token,
    pce_fqdn,
    pce_port,
    api_version,
    org_id,
    api_ip_lists_url,
    ssl_verify,
    filename=None,
    timeout=None,
    max_retries=None,
):
    """GET the org IP lists (typically ``sec_policy/active/ip_lists``).

    Writes the collection to ``filename`` when given. Returns a Python list.
    """
    headers = {
        "Accept": "application/json",
        "Authorization": "{}:{}".format(session_login_username, login_session_token),
    }
    ip_lists_url = "{}:{}/{}/{}/{}".format(
        pce_fqdn, pce_port, api_version, org_id, api_ip_lists_url
    )
    log("Fetching IP lists: {}".format(ip_lists_url))
    data = getAPI(
        ip_lists_url,
        headers,
        session_login_username,
        login_session_token,
        ssl_verify,
        timeout=timeout,
        max_retries=max_retries,
    )
    items = data
    if isinstance(items, dict) and isinstance(items.get("data"), list):
        items = items["data"]
    if isinstance(items, str):
        items = json.loads(items)
    if not isinstance(items, list):
        raise RuntimeError(
            "Expected IP list collection, got {!r}".format(type(data).__name__)
        )
    if filename:
        with open(filename, "w") as handle:
            json.dump(items, handle)
        log("IP lists saved to {}".format(filename))
        publish_shared_json(filename)
    log("Fetched {} IP lists".format(len(items)))
    return items


def waitForAsyncJobCompletion(async_job_full_url, sync_headers,session_login_username,login_session_token, ssl_verify, timeout=None):
    """Poll an Illumio async job until it leaves the pending states.

    Treats ``running``, ``queued``, and ``pending`` as still-in-progress so a
    409 ``duplicate_async_jobs`` hand-off (job may still be queued) is waited
    out the same way as a freshly started job.

    ``timeout`` is optional seconds for each sync job-status GET.
    HTTP 429 on a poll is retried inside :func:`getAPI` (``Retry-After`` /
    linear backoff) instead of aborting the job. A timed-out or dropped
    poll is treated as still-in-progress: the helper logs it and keeps
    waiting, because the PCE job may still be running.
    """
    pending_statuses = {"running", "queued", "pending"}
    started = time.monotonic()
    consecutive_transient = 0
    job_get_response = None
    status = "pending"

    while status in pending_statuses:
        try:
            job_get_response = getAPI(
                async_job_full_url,
                sync_headers,
                session_login_username,
                login_session_token,
                ssl_verify,
                timeout=timeout,
            )
        except _TRANSIENT_REQUEST_EXCEPTIONS as exc:
            consecutive_transient += 1
            log(
                "Job-status poll failed ({}); keeping the job wait "
                "({}/{}) elapsed {}".format(
                    exc,
                    consecutive_transient,
                    http_retry_attempts(),
                    _format_elapsed(time.monotonic() - started),
                )
            )
            if consecutive_transient >= http_retry_attempts():
                raise RuntimeError(
                    "Async job {} status poll failed {} times in a row: "
                    "{}".format(async_job_full_url, consecutive_transient, exc)
                )
            time.sleep(5)
            continue
        consecutive_transient = 0
        status = (job_get_response.get("status") or "").lower()
        if status in pending_statuses:
            log(
                "Job is still running (status: {}, elapsed {})".format(
                    status, _format_elapsed(time.monotonic() - started)
                )
            )
            time.sleep(5)

    log(
        "Job has completed (status: {}, elapsed {})".format(
            status, _format_elapsed(time.monotonic() - started)
        )
    )
    log(type(job_get_response))
    log(job_get_response)

    if status not in ("done", "completed"):
        raise RuntimeError(
            "Async job {} finished with unexpected status {!r}: {!r}".format(
                async_job_full_url, status, job_get_response
            )
        )

    return job_get_response





class TrafficQueryCancelled(Exception):
    """Raised when an Explorer async traffic query is stopped by the caller."""

    def __init__(self, message="Traffic query cancelled", partial=None):
        Exception.__init__(self, message)
        self.partial = partial


class TrafficQueryKilled(Exception):
    """Raised when the PCE finishes an Explorer job with status ``killed``."""


def requestAsyncTrafficCancel(
    async_job_full_url,
    sync_headers,
    session_login_username,
    login_session_token,
    ssl_verify,
    timeout=None,
):
    """PUT ``status=cancel_requested`` on a traffic_flows/async_queries job."""
    headers = dict(sync_headers or {})
    headers["Content-Type"] = "application/json"
    response = putAPI(
        async_job_full_url,
        headers,
        session_login_username,
        login_session_token,
        ssl_verify,
        json_payload={"status": "cancel_requested"},
        timeout=timeout,
    )
    code = getattr(response, "status_code", None)
    log(
        "Requested cancel for traffic query {} (HTTP {})".format(
            async_job_full_url, code
        )
    )
    return response


def _sleep_until_cancelled(seconds, cancel_check=None):
    """Sleep up to ``seconds``, returning True if ``cancel_check`` fired."""
    deadline = time.monotonic() + max(0.0, float(seconds))
    while time.monotonic() < deadline:
        if cancel_check and cancel_check():
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(0.5, remaining))
    return bool(cancel_check and cancel_check())


def waitForAsyncTrafficCompletion(
    async_job_full_url,
    sync_headers,
    session_login_username,
    login_session_token,
    ssl_verify,
    max_retries=150,
    retry_after=TRAFFIC_STATUS_POLL_SEC,
    timeout=None,
    cancel_check=None,
):
    """Poll a ``traffic_flows/async_queries`` job until it leaves pending states.

    Explorer jobs report ``queued`` then ``working`` (some PCEs use
    ``running`` / ``pending``) and finish as ``completed``. Status is
    checked every 30 seconds. Failed / canceled jobs raise instead of
    spinning forever.

    ``query_timeout`` on the job (seconds) extends the retry budget when
    present so a 90-day query is not aborted while the PCE is still working.

    When ``cancel_check`` returns true, PUT ``cancel_requested`` and raise
    ``TrafficQueryCancelled``. Blocking HTTP GETs still finish; cancel is
    checked between polls.
    """
    pending_statuses = {"running", "queued", "pending", "working", "cancel_requested"}
    success_statuses = {"completed", "done"}
    failed_statuses = {"failed", "canceled", "cancelled", "error"}
    started = time.monotonic()
    cancel_sent = False

    def _raise_if_cancelled():
        if not (cancel_check and cancel_check()):
            return
        nonlocal cancel_sent
        if not cancel_sent:
            try:
                requestAsyncTrafficCancel(
                    async_job_full_url,
                    sync_headers,
                    session_login_username,
                    login_session_token,
                    ssl_verify,
                    timeout=timeout,
                )
                cancel_sent = True
            except Exception as exc:
                log(
                    "Failed to request PCE cancel for {}: {}".format(
                        async_job_full_url, exc
                    )
                )
        raise TrafficQueryCancelled("Traffic query cancelled")

    _raise_if_cancelled()
    _notify_query_phase("waiting")
    job_get_response = getAPI(
        async_job_full_url,
        sync_headers,
        session_login_username,
        login_session_token,
        ssl_verify,
        timeout=timeout,
    )
    status = (job_get_response.get("status") or "").lower()
    retry_count = 0
    retry_budget = max_retries
    timeout_raw = job_get_response.get("query_timeout")
    if timeout_raw not in (None, ""):
        try:
            timeout_retries = int(float(timeout_raw)) // int(retry_after) + 12
            retry_budget = max(retry_budget, timeout_retries)
        except (TypeError, ValueError):
            pass

    while status not in success_statuses:
        _raise_if_cancelled()
        if status == "killed":
            raise TrafficQueryKilled(
                "Traffic query {} was killed by the PCE.".format(async_job_full_url)
            )
        if status in failed_statuses:
            if cancel_check and cancel_check() and status in ("canceled", "cancelled"):
                raise TrafficQueryCancelled("Traffic query cancelled")
            _notify_query_phase("failed")
            raise RuntimeError(
                "Traffic query {} finished with status {!r}: {!r}".format(
                    async_job_full_url, status, job_get_response
                )
            )
        if retry_count >= retry_budget:
            raise RuntimeError(
                "Max retries exceeded waiting for traffic query {} (last status {!r})".format(
                    async_job_full_url, status
                )
            )
        if status not in pending_statuses:
            log(
                "Unrecognized traffic query status {!r}; continuing to poll".format(
                    status
                )
            )
        detail = "status: {}, elapsed {}".format(
            status, _format_elapsed(time.monotonic() - started)
        )
        window = current_query_window()
        if window:
            span, window_start, window_end = window
            if span:
                detail = "{}, window {}".format(detail, span)
            if window_start and window_end:
                detail = "{}, {} .. {}".format(detail, window_start, window_end)
        log("Job is still running ({})".format(detail))
        if _sleep_until_cancelled(retry_after, cancel_check):
            _raise_if_cancelled()
        job_get_response = getAPI(
            async_job_full_url,
            sync_headers,
            session_login_username,
            login_session_token,
            ssl_verify,
            timeout=timeout,
        )
        status = (job_get_response.get("status") or "").lower()
        retry_count += 1

    _raise_if_cancelled()
    _notify_query_phase("query_completed")
    log(
        "Job has completed (status: {}, elapsed {})".format(
            status, _format_elapsed(time.monotonic() - started)
        )
    )
    log(type(job_get_response))
    log(job_get_response)

    return job_get_response

def getAllLabelsASyncAPI (session_login_username,login_session_token,pce_fqdn,pce_port,api_version,org_id,api_labels_url,ssl_verify,filename='labels.json', async_timeout=None, sync_timeout=None, download_timeout=None):
    
    sync_headers = {
        "Accept": "application/json",
        "Authorization": "{}:{}".format(session_login_username,login_session_token)
    }

    async_headers = {
        "Accept": "application/json",
        "Prefer": "respond-async",
        "Authorization": "{}:{}".format(session_login_username,login_session_token)
    }
    labels_url = "{}:{}/{}/{}/{}".format(pce_fqdn,pce_port,api_version,org_id,api_labels_url)
    #print (url)

    #Call API function with all needed parameters
    json_response = getAsyncAPI(labels_url, async_headers,session_login_username,login_session_token, ssl_verify, timeout=async_timeout)

    async_job_location, async_retry_after = _validate_async_initiation(json_response, "labels")
    print("sync_job_location: {}".format(async_job_location))
    print("async_retry_after: {}".format(async_retry_after))

    time.sleep(int(async_retry_after))

    async_job_full_url = "{}:{}/{}{}".format(pce_fqdn,pce_port,api_version,async_job_location)
    print("async_job_full_url: {}".format(async_job_full_url)) 
    
    #job_get_response = getAPI(async_job_full_url, sync_headers,session_login_username,login_session_token, ssl_verify) # sync call API
    job_get_response = waitForAsyncJobCompletion(async_job_full_url, sync_headers,session_login_username,login_session_token, ssl_verify, timeout=sync_timeout)
   

    print (type(job_get_response))

    async_job_download_href = job_get_response.get('result').get('href')

    print ( "Job download href : {} ".format(async_job_download_href))
 



    async_results_url = "{}:{}/{}{}".format(pce_fqdn,pce_port,api_version,async_job_download_href)

    print ("async_results_url : {}".format(async_results_url))

    download_async_results =  getAPI(async_results_url, sync_headers,session_login_username,login_session_token, ssl_verify, timeout=DEFAULT_DOWNLOAD_TIMEOUT_SEC if download_timeout is None else download_timeout) # sync call API


    download_async_results_json = _save_async_collection(
        filename, download_async_results
    )
        
        
    print("Response saved to {}".format(filename))
    publish_shared_json(filename)





    print(type(download_async_results_json))
    return download_async_results_json

def getAllLabelGroupsASyncAPI (session_login_username,login_session_token,pce_fqdn,pce_port,api_version,org_id,api_label_groups_url,ssl_verify,filename='label_groups.json', endpoint_label="label groups"):
    
    sync_headers = {
        "Accept": "application/json",
        "Authorization": "{}:{}".format(session_login_username,login_session_token)
    }

    async_headers = {
        "Accept": "application/json",
        "Prefer": "respond-async",
        "Authorization": "{}:{}".format(session_login_username,login_session_token)
    }
    label_groups_url = "{}:{}/{}/{}/{}".format(pce_fqdn,pce_port,api_version,org_id,api_label_groups_url)
    print (label_groups_url)

    #Call API function with all needed parameters
    json_response = getAsyncAPI(label_groups_url, async_headers,session_login_username,login_session_token, ssl_verify)

    async_job_location, async_retry_after = _validate_async_initiation(json_response, endpoint_label)
    print("sync_job_location: {}".format(async_job_location))
    print("async_retry_after: {}".format(async_retry_after))

    time.sleep(int(async_retry_after))

    async_job_full_url = "{}:{}/{}{}".format(pce_fqdn,pce_port,api_version,async_job_location)
    print("async_job_full_url: {}".format(async_job_full_url)) 
    
    #job_get_response = getAPI(async_job_full_url, sync_headers,session_login_username,login_session_token, ssl_verify) # sync call API
    job_get_response = waitForAsyncJobCompletion(async_job_full_url, sync_headers,session_login_username,login_session_token, ssl_verify)
   

    print (type(job_get_response))

    async_job_download_href = job_get_response.get('result').get('href')

    print ( "Job download href : {} ".format(async_job_download_href))
 



    async_results_url = "{}:{}/{}{}".format(pce_fqdn,pce_port,api_version,async_job_download_href)

    print ("async_results_url : {}".format(async_results_url))

    download_async_results =  getAPI(async_results_url, sync_headers,session_login_username,login_session_token, ssl_verify) # sync call API


    download_async_results_json = _save_async_collection(
        filename, download_async_results
    )
        
        
    print("Response saved to {}".format(filename))
    publish_shared_json(filename)





    print(type(download_async_results_json))
    return download_async_results_json

def _normalize_traffic_flows(download_response):
    """Return a list of flow dicts from a traffic-query download body.

    ``GET .../traffic_flows/async_queries/{uuid}/download`` returns a JSON
    array of flow objects. Older code expected ``{"entries": [...]}``; accept
    both so callers don't depend on the wrapper shape.
    """
    if download_response is None:
        return []
    if isinstance(download_response, list):
        return download_response
    if isinstance(download_response, dict):
        for key in ("entries", "flows", "data"):
            val = download_response.get(key)
            if isinstance(val, list):
                return val
        if "src" in download_response or "dst" in download_response:
            return [download_response]
    raise RuntimeError(
        "Unexpected traffic query download type: {}".format(
            type(download_response).__name__
        )
    )


def _csv_cell(value):
    """Serialize nested JSON values so csv.DictWriter can emit a row."""
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, separators=(",", ":"))
    return value


def runTrafficQueryASyncAPI(
    session_login_username,
    login_session_token,
    pce_fqdn,
    pce_port,
    api_version,
    org_id,
    traffic_query_url,
    payload,
    ssl_verify,
    async_timeout=None,
    sync_timeout=None,
    download_timeout=None,
    cancel_check=None,
    on_job=None,
):
    """POST ``traffic_flows/async_queries``, poll until completed, download flows.

    Returns a list of flow dicts (possibly empty). Returns ``None`` when the
    query could not be created.

    ``cancel_check`` is an optional zero-arg callable; when it returns true the
    in-flight Explorer job is cancelled via PUT and ``TrafficQueryCancelled``
    is raised. ``on_job(job_url_or_none, meta)`` is notified when a job href is
    known and again with ``None`` when the job is cleared.
    """
    sync_headers = {
        "Accept": "application/json",
        "Authorization": "{}:{}".format(session_login_username, login_session_token)
    }

    async_headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "Prefer": "respond-async",
        "Authorization": "{}:{}".format(session_login_username, login_session_token)
    }

    log("pce_fqdn: {}, pce_port: {}, api_version: {}, org_id: {}, traffic_query_url: {}".format(
        pce_fqdn, pce_port, api_version, org_id, traffic_query_url))

    full_traffic_query_url = "{}:{}/{}/{}/{}".format(
        pce_fqdn, pce_port, api_version, org_id, traffic_query_url
    )
    log(full_traffic_query_url)

    if cancel_check and cancel_check():
        raise TrafficQueryCancelled("Traffic query cancelled")

    _notify_query_phase("requested")
    json_response = postAsyncAPI(
        full_traffic_query_url,
        async_headers,
        payload,
        session_login_username,
        login_session_token,
        ssl_verify,
        timeout=async_timeout,
    )

    if not json_response or (isinstance(json_response, dict) and json_response.get("status") == "error"):
        log("Failed to get traffic query response")
        _notify_query_phase("failed")
        return None

    href = json_response.get("href")
    status = json_response.get("status")
    if not href:
        log("Missing href in traffic query response. Status: {}, body: {}".format(
            status, json_response
        ))
        _notify_query_phase("failed")
        return None

    log("Status: {}, Href: {}".format(status, href))
    async_job_full_url = "{}:{}/{}{}".format(pce_fqdn, pce_port, api_version, href)
    log("async_job_full_url: {}".format(async_job_full_url))

    job_meta = {
        "headers": sync_headers,
        "username": session_login_username,
        "token": login_session_token,
        "ssl_verify": ssl_verify,
        "timeout": sync_timeout,
    }
    if on_job:
        try:
            on_job(async_job_full_url, job_meta)
        except Exception as exc:
            log("on_job callback failed: {}".format(exc))

    try:
        if cancel_check and cancel_check():
            try:
                requestAsyncTrafficCancel(
                    async_job_full_url,
                    sync_headers,
                    session_login_username,
                    login_session_token,
                    ssl_verify,
                    timeout=sync_timeout,
                )
            except Exception as exc:
                log("Failed to request PCE cancel: {}".format(exc))
            raise TrafficQueryCancelled("Traffic query cancelled")

        try:
            waitForAsyncTrafficCompletion(
                async_job_full_url,
                sync_headers,
                session_login_username,
                login_session_token,
                ssl_verify,
                timeout=sync_timeout,
                cancel_check=cancel_check,
            )

            if cancel_check and cancel_check():
                raise TrafficQueryCancelled("Traffic query cancelled")

            _notify_query_phase("downloading")
            download_url = async_job_full_url.rstrip("/") + "/download"
            log("Download URL: {}".format(download_url))
            download_response = getAPI(
                download_url,
                sync_headers,
                session_login_username,
                login_session_token,
                ssl_verify,
                timeout=DEFAULT_DOWNLOAD_TIMEOUT_SEC if download_timeout is None else download_timeout,
            )
            if cancel_check and cancel_check():
                raise TrafficQueryCancelled("Traffic query cancelled")
            flows = _normalize_traffic_flows(download_response)
            if not flows:
                log("Error: The traffic report has no entries.")
            _notify_query_phase("download_completed")
            return flows
        except (TrafficQueryCancelled, TrafficQueryKilled):
            raise
        except Exception:
            _notify_query_phase("failed")
            raise
    finally:
        if on_job:
            try:
                on_job(None, None)
            except Exception as exc:
                log("on_job clear callback failed: {}".format(exc))


def TrafficQueryASyncAPI(session_login_username, login_session_token, pce_fqdn, pce_port, api_version, org_id, traffic_query_url, payload, ssl_verify, traffic_query_filename):
    """Run an Explorer async traffic query and write the flows as JSON.

    Parameters:
    - session_login_username: string
    - login_session_token: string
    - pce_fqdn: string
    - pce_port: string
    - api_version: string
    - org_id: string
    - traffic_query_url: string
    - payload: dict
    - ssl_verify: boolean
    - traffic_query_filename: string (JSON path)
    """
    flows = runTrafficQueryASyncAPI(
        session_login_username,
        login_session_token,
        pce_fqdn,
        pce_port,
        api_version,
        org_id,
        traffic_query_url,
        payload,
        ssl_verify,
    )
    if flows is None:
        return None

    if not traffic_query_filename.endswith(".json"):
        traffic_query_filename = traffic_query_filename.rsplit(".", 1)[0] + ".json"

    with open(traffic_query_filename, "w") as json_file:
        json.dump(flows, json_file, indent=2)

    print("Traffic query results saved to {}".format(traffic_query_filename))
    return flows


def TrafficQueryASyncAPItoCSV(session_login_username, login_session_token, pce_fqdn, pce_port, api_version, org_id, traffic_query_url, payload, ssl_verify, traffic_query_filename):
    """
    Clone of TrafficQueryASyncAPI that outputs to CSV instead of JSON
    
    Parameters are identical to TrafficQueryASyncAPI:
    - session_login_username: string
    - login_session_token: string
    - pce_fqdn: string
    - pce_port: string
    - api_version: string
    - org_id: string
    - traffic_query_url: string
    - payload: dict
    - ssl_verify: boolean
    - traffic_query_filename: string (will have .csv extension)
    """
    flows = runTrafficQueryASyncAPI(
        session_login_username,
        login_session_token,
        pce_fqdn,
        pce_port,
        api_version,
        org_id,
        traffic_query_url,
        payload,
        ssl_verify,
    )
    if flows is None:
        return None

    if not traffic_query_filename.endswith(".csv"):
        traffic_query_filename = traffic_query_filename.rsplit(".", 1)[0] + ".csv"

    try:
        if not flows:
            with open(traffic_query_filename, "w", newline="") as csvfile:
                csvfile.write("")
            print("Traffic query results saved to {} (empty)".format(traffic_query_filename))
            return flows

        headers = list(flows[0].keys())
        with open(traffic_query_filename, "w", newline="") as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=headers, extrasaction="ignore")
            writer.writeheader()
            for entry in flows:
                if not isinstance(entry, dict):
                    continue
                writer.writerow({key: _csv_cell(entry.get(key)) for key in headers})

        print("Traffic query results saved to {}".format(traffic_query_filename))
        return flows

    except Exception as e:
        print("Error writing CSV file: {}".format(str(e)))
        return None

def getLabelhref(labels_json, label_name, label_key):
    """
    Get the href for a specific label from the labels JSON
    """
    try:
        # If labels_json is a tuple (which happens with print statements), get the second element
        if isinstance(labels_json, tuple):
            labels_json = labels_json[1]
            
        # Parse JSON if it's a string (handle escaped quotes)
        if isinstance(labels_json, str):
            if labels_json.startswith('"') and labels_json.endswith('"'):
                labels_json = labels_json[1:-1]
            labels_json = labels_json.replace('\\"', '"')
            labels_json = json.loads(labels_json)
            
        # Iterate through labels
        for label in labels_json:
            if (label.get('value') == label_name and 
                label.get('key') == label_key):
                return label.get('href')
        
        print("Warning: Label '{}' of type '{}' not found".format(label_name, label_key))
        return None
        
    except Exception as e:
        print("Error getting label href: {}".format(str(e)))
        print("Label JSON type: {}".format(type(labels_json)))
        return None

def find_matching_ven(ven_href, vens_data):
    """
    Find a VEN that matches the given ven_href in the vens_data.
    Returns the matching VEN data or None if not found.
    """
    for ven in vens_data:
        if ven["href"] == ven_href:
            return ven
    return None

def getAllVensASyncAPI (session_login_username,login_session_token,pce_fqdn,pce_port,api_version,org_id,api_vens_url,ssl_verify,filename, async_timeout=None, sync_timeout=None, download_timeout=None):
    
    
    sync_headers = {
        "Accept": "application/json",
        "Authorization": "{}:{}".format(session_login_username,login_session_token)
    }

    async_headers = {
        "Accept": "application/json",
        "Prefer": "respond-async",
        "Authorization": "{}:{}".format(session_login_username,login_session_token)
    }
    

    vens_url = "{}:{}/{}/{}/{}".format(pce_fqdn,pce_port,api_version,org_id,api_vens_url)
    print (vens_url)
    #Call API function with all needed parameters
    json_response = getAsyncAPI(vens_url, async_headers,session_login_username,login_session_token, ssl_verify, timeout=async_timeout)

    async_job_location, async_retry_after = _validate_async_initiation(json_response, "VENs")
    print("sync_job_location: {}".format(async_job_location))
    print("async_retry_after: {}".format(async_retry_after))

    time.sleep(int(async_retry_after))

    async_job_full_url = "{}:{}/{}{}".format(pce_fqdn,pce_port,api_version,async_job_location)
    print("async_job_full_url: {}".format(async_job_full_url)) 
    
    #job_get_response = getAPI(async_job_full_url, sync_headers,session_login_username,login_session_token, ssl_verify) # sync call API
    job_get_response = waitForAsyncJobCompletion(async_job_full_url, sync_headers,session_login_username,login_session_token, ssl_verify, timeout=sync_timeout)
   

    print (type(job_get_response))
    print(job_get_response)

    async_job_download_href = job_get_response.get('result').get('href')

    print ( "Job download href : {} ".format(async_job_download_href))
 



    async_results_url = "{}:{}/{}{}".format(pce_fqdn,pce_port,api_version,async_job_download_href)

    print ("async_results_url : {}".format(async_results_url))

    download_async_results =  getAPI(async_results_url, sync_headers,session_login_username,login_session_token, ssl_verify, timeout=DEFAULT_DOWNLOAD_TIMEOUT_SEC if download_timeout is None else download_timeout) # sync call API


#    download_async_results_json = json.dumps(download_async_results, indent=4)
    download_async_results_json = _save_async_collection(
        filename, download_async_results
    )
        
    print("Response saved to {}".format(filename))
    publish_shared_json(filename)





    print(type(download_async_results_json))
    return download_async_results_json   

def getAllWorkloadsASyncAPI (session_login_username,login_session_token,pce_fqdn,pce_port,api_version,org_id,api_workloads_url,ssl_verify,filename, async_timeout=None, sync_timeout=None, download_timeout=None, query=None):
    
    sync_headers = {
        "Accept": "application/json",
        "Authorization": "{}:{}".format(session_login_username,login_session_token)
    }

    async_headers = {
        "Accept": "application/json",
        "Prefer": "respond-async",
        "Authorization": "{}:{}".format(session_login_username,login_session_token)
    }
    workloads_url = "{}:{}/{}/{}/{}".format(pce_fqdn,pce_port,api_version,org_id,api_workloads_url)
    if query:
        query = str(query).lstrip()
        if query and not query.startswith("?"):
            query = "?" + query
        workloads_url = workloads_url + query
    #print (url)
    
    #Call API function with all needed parameters
    json_response = getAsyncAPI(workloads_url, async_headers,session_login_username,login_session_token, ssl_verify, timeout=async_timeout)

    async_job_location, async_retry_after = _validate_async_initiation(json_response, "all workloads")
    print("sync_job_location: {}".format(async_job_location))
    print("async_retry_after: {}".format(async_retry_after))

    time.sleep(int(async_retry_after))

    async_job_full_url = "{}:{}/{}{}".format(pce_fqdn,pce_port,api_version,async_job_location)
    print("async_job_full_url: {}".format(async_job_full_url)) 
    
    #job_get_response = getAPI(async_job_full_url, sync_headers,session_login_username,login_session_token, ssl_verify) # sync call API
    job_get_response = waitForAsyncJobCompletion(async_job_full_url, sync_headers,session_login_username,login_session_token, ssl_verify, timeout=sync_timeout)
   

    print (type(job_get_response))
    print(job_get_response)

    async_job_download_href = job_get_response.get('result').get('href')

    print ( "Job download href : {} ".format(async_job_download_href))
 



    async_results_url = "{}:{}/{}{}".format(pce_fqdn,pce_port,api_version,async_job_download_href)

    print ("async_results_url : {}".format(async_results_url))

    download_async_results =  getAPI(async_results_url, sync_headers,session_login_username,login_session_token, ssl_verify, timeout=DEFAULT_DOWNLOAD_TIMEOUT_SEC if download_timeout is None else download_timeout) # sync call API


#    download_async_results_json = json.dumps(download_async_results, indent=4)
    download_async_results_json = _save_async_collection(
        filename, download_async_results
    )
        
    print("Response saved to {}".format(filename))
    publish_shared_json(filename)





    print(type(download_async_results_json))
    return download_async_results_json

def getUnmanagedWorkloadsASyncAPI (session_login_username,login_session_token,pce_fqdn,pce_port,api_version,org_id,api_workloads_url,ssl_verify,filename):
    
    sync_headers = {
        "Accept": "application/json",
        "Authorization": "{}:{}".format(session_login_username,login_session_token)
    }

    async_headers = {
        "Accept": "application/json",
        "Prefer": "respond-async",
        "Authorization": "{}:{}".format(session_login_username,login_session_token)
    }
    unmanaged_not_deleted = "?managed=false&deleted=false"
    workloads_url = "{}:{}/{}/{}/{}".format(pce_fqdn,pce_port,api_version,org_id,api_workloads_url) + unmanaged_not_deleted
    #print (url)
    
    #Call API function with all needed parameters
    json_response = getAsyncAPI(workloads_url, async_headers,session_login_username,login_session_token, ssl_verify)

    async_job_location, async_retry_after = _validate_async_initiation(json_response, "unmanaged workloads")
    print("sync_job_location: {}".format(async_job_location))
    print("async_retry_after: {}".format(async_retry_after))

    time.sleep(int(async_retry_after))

    async_job_full_url = "{}:{}/{}{}".format(pce_fqdn,pce_port,api_version,async_job_location)
    print("async_job_full_url: {}".format(async_job_full_url)) 
    
    #job_get_response = getAPI(async_job_full_url, sync_headers,session_login_username,login_session_token, ssl_verify) # sync call API
    job_get_response = waitForAsyncJobCompletion(async_job_full_url, sync_headers,session_login_username,login_session_token, ssl_verify)
   

    print (type(job_get_response))
    print(job_get_response)

    async_job_download_href = job_get_response.get('result').get('href')

    print ( "Job download href : {} ".format(async_job_download_href))
 



    async_results_url = "{}:{}/{}{}".format(pce_fqdn,pce_port,api_version,async_job_download_href)

    print ("async_results_url : {}".format(async_results_url))

    download_async_results =  getAPI(async_results_url, sync_headers,session_login_username,login_session_token, ssl_verify) # sync call API


#    download_async_results_json = json.dumps(download_async_results, indent=4)
    download_async_results_json = _save_async_collection(
        filename, download_async_results
    )
        
    print("Response saved to {}".format(filename))





    print(type(download_async_results_json))
    return download_async_results_json

def getManagedWorkloadsASyncAPI (session_login_username,login_session_token,pce_fqdn,pce_port,api_version,org_id,api_workloads_url,ssl_verify,filename, async_timeout=None, sync_timeout=None, download_timeout=None):
    
    sync_headers = {
        "Accept": "application/json",
        "Authorization": "{}:{}".format(session_login_username,login_session_token)
    }

    async_headers = {
        "Accept": "application/json",
        "Prefer": "respond-async",
        "Authorization": "{}:{}".format(session_login_username,login_session_token)
    }
    unmanaged_not_deleted = "?managed=true&deleted=false"
    workloads_url = "{}:{}/{}/{}/{}".format(pce_fqdn,pce_port,api_version,org_id,api_workloads_url) + unmanaged_not_deleted
    #print (url)
    
    #Call API function with all needed parameters
    json_response = getAsyncAPI(workloads_url, async_headers,session_login_username,login_session_token, ssl_verify, timeout=async_timeout)

    async_job_location, async_retry_after = _validate_async_initiation(json_response, "managed workloads")
    print("sync_job_location: {}".format(async_job_location))
    print("async_retry_after: {}".format(async_retry_after))

    time.sleep(int(async_retry_after))

    async_job_full_url = "{}:{}/{}{}".format(pce_fqdn,pce_port,api_version,async_job_location)
    print("async_job_full_url: {}".format(async_job_full_url)) 
    
    #job_get_response = getAPI(async_job_full_url, sync_headers,session_login_username,login_session_token, ssl_verify) # sync call API
    job_get_response = waitForAsyncJobCompletion(async_job_full_url, sync_headers,session_login_username,login_session_token, ssl_verify, timeout=sync_timeout)
   

    print (type(job_get_response))
    print(job_get_response)

    async_job_download_href = job_get_response.get('result').get('href')

    print ( "Job download href : {} ".format(async_job_download_href))
 



    async_results_url = "{}:{}/{}{}".format(pce_fqdn,pce_port,api_version,async_job_download_href)

    print ("async_results_url : {}".format(async_results_url))

    download_async_results =  getAPI(async_results_url, sync_headers,session_login_username,login_session_token, ssl_verify, timeout=DEFAULT_DOWNLOAD_TIMEOUT_SEC if download_timeout is None else download_timeout) # sync call API


#    download_async_results_json = json.dumps(download_async_results, indent=4)
    download_async_results_json = _save_async_collection(
        filename, download_async_results
    )
        
    print("Response saved to {}".format(filename))
    publish_shared_json(filename)





    print(type(download_async_results_json))
    return download_async_results_json

def getAllActiveRulesetsASyncAPI (session_login_username,login_session_token,pce_fqdn,pce_port,api_version,org_id,api_active_rulesets_url,ssl_verify,filename):
    
    sync_headers = {
        "Accept": "application/json",
        "Authorization": "{}:{}".format(session_login_username,login_session_token)
    }

    async_headers = {
        "Accept": "application/json",
        "Prefer": "respond-async",
        "Authorization": "{}:{}".format(session_login_username,login_session_token)
    }
    active_rulesets_url = "{}:{}/{}/{}/{}".format(pce_fqdn,pce_port,api_version,org_id,api_active_rulesets_url)
    print (active_rulesets_url)
    
    #Call API function with all needed parameters
    json_response = getAsyncAPI(active_rulesets_url, async_headers,session_login_username,login_session_token, ssl_verify)

    async_job_location, async_retry_after = _validate_async_initiation(json_response, "active rulesets")
    print("sync_job_location: {}".format(async_job_location))
    print("async_retry_after: {}".format(async_retry_after))

    time.sleep(int(async_retry_after))

    async_job_full_url = "{}:{}/{}{}".format(pce_fqdn,pce_port,api_version,async_job_location)
    print("async_job_full_url: {}".format(async_job_full_url)) 
    
    #job_get_response = getAPI(async_job_full_url, sync_headers,session_login_username,login_session_token, ssl_verify) # sync call API
    job_get_response = waitForAsyncJobCompletion(async_job_full_url, sync_headers,session_login_username,login_session_token, ssl_verify)
   

    print (type(job_get_response))
    print(job_get_response)

    async_job_download_href = job_get_response.get('result').get('href')

    print ( "Job download href : {} ".format(async_job_download_href))
 



    async_results_url = "{}:{}/{}{}".format(pce_fqdn,pce_port,api_version,async_job_download_href)

    print ("async_results_url : {}".format(async_results_url))

    download_async_results =  getAPI(async_results_url, sync_headers,session_login_username,login_session_token, ssl_verify) # sync call API


#    download_async_results_json = json.dumps(download_async_results, indent=4)
    download_async_results_json = _save_async_collection(
        filename, download_async_results
    )
        
    print("Response saved to {}".format(filename))





    print(type(download_async_results_json))
    return download_async_results_json


def getAllDraftRulesetsASyncAPI (session_login_username,login_session_token,pce_fqdn,pce_port,api_version,org_id,api_draft_rulesets_url,ssl_verify,filename):
    
    sync_headers = {
        "Accept": "application/json",
        "Authorization": "{}:{}".format(session_login_username,login_session_token)
    }

    async_headers = {
        "Accept": "application/json",
        "Prefer": "respond-async",
        "Authorization": "{}:{}".format(session_login_username,login_session_token)
    }
    draft_rulesets_url = "{}:{}/{}/{}/{}".format(pce_fqdn,pce_port,api_version,org_id,api_draft_rulesets_url)
    print (draft_rulesets_url)
    
    #Call API function with all needed parameters
    json_response = getAsyncAPI(draft_rulesets_url, async_headers,session_login_username,login_session_token, ssl_verify)

    async_job_location, async_retry_after = _validate_async_initiation(json_response, "draft rulesets")
    print("sync_job_location: {}".format(async_job_location))
    print("async_retry_after: {}".format(async_retry_after))

    time.sleep(int(async_retry_after))

    async_job_full_url = "{}:{}/{}{}".format(pce_fqdn,pce_port,api_version,async_job_location)
    print("async_job_full_url: {}".format(async_job_full_url)) 
    
    #job_get_response = getAPI(async_job_full_url, sync_headers,session_login_username,login_session_token, ssl_verify) # sync call API
    job_get_response = waitForAsyncJobCompletion(async_job_full_url, sync_headers,session_login_username,login_session_token, ssl_verify)
   

    print (type(job_get_response))
    print(job_get_response)

    async_job_download_href = job_get_response.get('result').get('href')

    print ( "Job download href : {} ".format(async_job_download_href))
 



    async_results_url = "{}:{}/{}{}".format(pce_fqdn,pce_port,api_version,async_job_download_href)

    print ("async_results_url : {}".format(async_results_url))

    download_async_results =  getAPI(async_results_url, sync_headers,session_login_username,login_session_token, ssl_verify) # sync call API


#    download_async_results_json = json.dumps(download_async_results, indent=4)
    download_async_results_json = _save_async_collection(
        filename, download_async_results
    )
        
    print("Response saved to {}".format(filename))





    print(type(download_async_results_json))
    return download_async_results_json



def getAllWorkloadsAPI (session_login_username,login_session_token,pce_fqdn,pce_port,api_version,org_id,api_workloads_url,ssl_verify):
    
    headers = {
        "Accept": "application/json",
        "Authorization": "{}:{}".format(session_login_username,login_session_token)
    }
    workloads_url = "{}:{}/{}/{}/{}".format(pce_fqdn,pce_port,api_version,org_id,api_workloads_url)
    #print (url)
    #Call API function with all needed parameters
    response = getAPI(workloads_url, headers,session_login_username,login_session_token, ssl_verify)

    return response
    


def getAllVENsAPI (session_login_username,login_session_token,pce_fqdn,pce_port,api_version,org_id,api_vens_url,ssl_verify):
    
    headers = {
        "Accept": "application/json",
        "Authorization": "{}:{}".format(session_login_username,login_session_token)
    }
    vens_url = "{}:{}/{}/{}/{}".format(pce_fqdn,pce_port,api_version,org_id,api_vens_url)
    #print (url)
    #Call API function with all needed parameters
    response = getAPI(vens_url, headers,session_login_username,login_session_token, ssl_verify)

    return response


def _save_async_collection(filename, payload):
    """Write an async download as compact JSON and return ``payload``.

    The previous save did ``json.dumps`` and then ``json.dump`` of that
    string. That keeps a second full copy of the body, and ``json.dump`` of
    one giant string asks the Windows cp1252 encoder for one huge buffer.
    A full managed-workload collection hits MemoryError there. Writing the
    objects themselves streams one field at a time.

    Non-ASCII text is stored as ``\\u`` escapes, so the file is ASCII.
    Readers that open it with UTF-8 and readers that still use the Windows
    locale encoding both get the same characters. The on-disk value is a
    JSON list or object, not a quoted string. Older quoted downloads still
    load through :func:`parse_async_collection`.
    """
    with open(filename, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(payload, handle, ensure_ascii=True, separators=(",", ":"))
        handle.write("\n")
    return payload


def parse_async_collection(payload):
    """Normalize the return value of the older ``get*ASyncAPI`` helpers.

    Those helpers historically ``json.dumps`` the downloaded collection before
    returning it, so callers often receive a JSON string (sometimes
    double-encoded). This returns a Python ``list`` (or raises).
    """
    data = payload
    if isinstance(data, str):
        data = json.loads(data)
    if isinstance(data, str):
        data = json.loads(data)
    if not isinstance(data, list):
        raise RuntimeError(
            "Expected async collection list, got {!r}".format(type(data).__name__)
        )
    return data


def getVenCompatibilityReport(
    session_login_username,
    login_session_token,
    pce_fqdn,
    pce_port,
    api_version,
    ven_href,
    ssl_verify,
    request_delay=0.2,
    max_retries=10,
    retry_base_delay=5.0,
    timeout=None,
):
    """GET ``/orgs/<org_id>/vens/<ven_id>/compatibility_report``.

    ``ven_href`` is the PCE path (e.g. ``/orgs/1/vens/<uuid>``), as
    returned on a managed workload's ``ven.href`` field. Returns the parsed
    JSON body on success (may be ``{}`` when the PCE has no report data yet).

    Pacing / rate-limit handling:
      * Sleeps ``request_delay`` seconds before every attempt (default 0.2s)
        to avoid hammering the PCE.
      * On HTTP 429, waits and retries up to ``max_retries`` times. Prefers
        the response ``Retry-After`` header when present; otherwise uses
        ``retry_base_delay`` with linear growth (5s, 10s, 15s, ...).
      * Connection resets / timeouts are retried for the API-call attempt
        budget per GET (shared HTTP retry helper, wait doubles between
        attempts) before
        the error is raised.

    ``timeout`` is optional seconds for each sync GET (default 1 minute).
    ``0`` disables the limit. Timeouts are retried like connection resets.

    Raises ``requests.HTTPError`` on non-2xx responses other than exhausted
    429 retries. Re-raises connection errors after the retry budget is spent.
    """
    if not ven_href:
        raise ValueError("ven_href is required")

    href = ven_href if ven_href.startswith("/") else "/{}".format(ven_href)
    headers = {
        "Accept": "application/json",
        "Authorization": "{}:{}".format(session_login_username, login_session_token),
    }
    # Match other helpers: "{fqdn}:{port}/{api_version}{href}/..."
    # -> https://host:443/api/v2/orgs/<org>/vens/<id>/compatibility_report
    url = "{}:{}/{}{}/compatibility_report".format(
        pce_fqdn, pce_port, api_version, href
    )

    attempt = 0
    while True:
        if request_delay and request_delay > 0:
            time.sleep(request_delay)

        print("GET {}".format(url))
        response = _request_get_with_retry(
            url,
            headers,
            session_login_username,
            login_session_token,
            ssl_verify,
            timeout=timeout,
        )

        if response.status_code == 429:
            attempt += 1
            if attempt > max_retries:
                print(
                    "GET {} failed with HTTP 429 after {} retries".format(
                        url, max_retries
                    )
                )
                print(
                    "Response body (first 500 chars): {}".format(response.text[:500])
                )
                response.raise_for_status()

            retry_after = response.headers.get("Retry-After")
            if retry_after:
                try:
                    delay = float(retry_after)
                except ValueError:
                    delay = retry_base_delay * attempt
            else:
                delay = retry_base_delay * attempt

            print(
                "HTTP 429 Too Many Requests for {} -- waiting {:.1f}s "
                "then retry ({}/{})".format(url, delay, attempt, max_retries)
            )
            time.sleep(delay)
            continue

        if not response.ok:
            print("GET {} failed with HTTP {}".format(url, response.status_code))
            print("Response body (first 500 chars): {}".format(response.text[:500]))
            response.raise_for_status()

        try:
            return response.json()
        except ValueError:
            print(
                "GET {} returned a non-JSON body (HTTP {}). First 500 chars:".format(
                    url, response.status_code
                )
            )
            print(response.text[:500])
            raise


def requestVenSupportReport(
    session_login_username,
    login_session_token,
    pce_fqdn,
    pce_port,
    api_version,
    org_id,
    ven_href,
    ssl_verify,
    request_delay=0.2,
    max_retries=10,
    retry_base_delay=5.0,
    timeout=None,
):
    """POST ``/orgs/<org>/support_report_requests`` for one VEN.

    Payload::

        {"ven": {"href": "/orgs/<org>/vens/<ven-id>"}}

    ``ven_href`` is the PCE path from a managed workload's ``ven.href``.
    Connection resets / timeouts use the shared HTTP retry helper. HTTP 429
    is retried with ``Retry-After`` (same pattern as compatibility GETs).

    Returns ``(http_status_code, body)``. ``body`` is the parsed JSON, or
    ``{}`` when the PCE returns an empty 2xx. Non-2xx responses are logged
    and raised as ``requests.HTTPError`` after retries are exhausted.
    """
    if not ven_href:
        raise ValueError("ven_href is required")

    href = ven_href if ven_href.startswith("/") else "/{}".format(ven_href)
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "Authorization": "{}:{}".format(session_login_username, login_session_token),
    }
    url = "{}:{}/{}/{}/support_report_requests".format(
        pce_fqdn, pce_port, api_version, org_id
    )
    payload = {"ven": {"href": href}}

    attempt = 0
    while True:
        if request_delay and request_delay > 0:
            time.sleep(request_delay)

        print("POST {}  {}".format(url, payload))
        response = _request_with_retry(
            "POST",
            url,
            headers,
            session_login_username,
            login_session_token,
            ssl_verify,
            json_payload=payload,
            timeout=timeout,
        )

        if response.status_code == 429:
            attempt += 1
            if attempt > max_retries:
                print(
                    "POST {} failed with HTTP 429 after {} retries".format(
                        url, max_retries
                    )
                )
                print(
                    "Response body (first 500 chars): {}".format(response.text[:500])
                )
                response.raise_for_status()

            retry_after = response.headers.get("Retry-After")
            if retry_after:
                try:
                    delay = float(retry_after)
                except ValueError:
                    delay = retry_base_delay * attempt
            else:
                delay = retry_base_delay * attempt

            print(
                "HTTP 429 Too Many Requests for {} -- waiting {:.1f}s "
                "then retry ({}/{})".format(url, delay, attempt, max_retries)
            )
            time.sleep(delay)
            continue

        if not response.ok:
            print("POST {} failed with HTTP {}".format(url, response.status_code))
            print("Response body (first 500 chars): {}".format(response.text[:500]))
            response.raise_for_status()

        print("POST {} succeeded with HTTP {}".format(url, response.status_code))
        if not response.content:
            return response.status_code, {}
        try:
            return response.status_code, response.json()
        except ValueError:
            return response.status_code, {}


def getCustomTimeEvents ( time1,time2,session_login_username,login_session_token,pce_fqdn,pce_port,api_version,org_id,api_event_url,ssl_verify):

    headers = {
        "Accept": "application/json",
        "Authorization": "{}:{}".format(session_login_username,login_session_token)
    }
    
    
    events_url = "{}:{}/{}/{}/{}?timestamp[gte]={}&timestamp[lte]={}".format(pce_fqdn,pce_port,api_version,org_id,api_event_url,time1,time2)
    #events?timestamp[gte]={}&timestamp[lte]={}

    response = getAPI(events_url, headers,session_login_username,login_session_token, ssl_verify)

    return response


class EventsDownloadError(Exception):
    """Async events datafile was not usable JSON.

    ``salvaged`` holds complete event objects read before the break, which
    may be empty.
    """

    def __init__(self, message, salvaged=None):
        super(EventsDownloadError, self).__init__(message)
        self.salvaged = salvaged or []


def _response_content_length(response):
    """Advertised body size, or None when the header is missing or not a number."""
    headers = getattr(response, "headers", None) or {}
    raw = headers.get("Content-Length")
    if raw is None:
        return None
    try:
        return int(str(raw).strip())
    except (TypeError, ValueError):
        return None


def _json_download_is_truncated(response, exc, text=None):
    """True when a large HTTP 200 stopped inside the JSON instead of after it.

    A datafile that is still being written, or a copy cut off by a proxy,
    comes back as HTTP 200 and dies on an unterminated value at the end.
    A short API error, or a syntax error with more JSON after it, is not
    this case.
    """
    if not isinstance(exc, json.JSONDecodeError):
        return False
    received = len(getattr(response, "content", None) or b"")
    expected = _response_content_length(response)
    short_read = expected is not None and received < expected
    body = response.text if text is None else text
    body = body or ""
    pos = int(exc.pos or 0)
    if pos < 0:
        pos = 0
    if pos > len(body):
        pos = len(body)
    tail = body[pos:]
    ended_at_eof = (not tail.strip()) or (exc.msg or "").startswith("Unterminated")
    if not short_read and not ended_at_eof:
        return False
    if short_read:
        return True
    return received >= TRUNCATED_JSON_MIN_BYTES or len(body) >= TRUNCATED_JSON_MIN_BYTES


def _schedule_truncated_json_retry(url, response, exc, short_reads, text=None):
    """Wait and ask the caller to GET ``url`` again. False when retries are used up."""
    if short_reads >= TRUNCATED_JSON_RETRIES:
        return False
    if not _json_download_is_truncated(response, exc, text=text):
        return False
    delay = TRUNCATED_JSON_DELAY_SEC * (short_reads + 1)
    received = len(getattr(response, "content", None) or b"")
    expected = _response_content_length(response)
    size = "{} bytes".format(received)
    if expected is not None:
        size = "{} of {} bytes".format(received, expected)
    log(
        "GET {} returned a short JSON body ({}, HTTP {}). "
        "Re-reading the same file in {:.0f}s ({}/{})".format(
            url,
            size,
            getattr(response, "status_code", ""),
            delay,
            short_reads + 1,
            TRUNCATED_JSON_RETRIES,
        )
    )
    if delay:
        time.sleep(delay)
    return True


def _json_break_snippet(text, pos, radius=160):
    """Text on either side of a JSON decoder failure."""
    if not text:
        return ""
    pos = 0 if pos is None else int(pos)
    if pos < 0:
        pos = 0
    if pos > len(text):
        pos = len(text)
    return text[max(0, pos - radius):min(len(text), pos + radius)]


def _log_json_body_error(url, response, exc):
    """Log a JSON parse failure without pretending the whole body is garbage.

    Large event downloads often fail far into an otherwise valid file. The
    first 500 characters are then valid JSON and hide the real break.
    """
    if isinstance(exc, json.JSONDecodeError):
        text = response.text or ""
        received = len(getattr(response, "content", None) or b"")
        expected = _response_content_length(response)
        if expected is None:
            size = "{} bytes".format(received)
        else:
            size = "{} of {} advertised bytes".format(received, expected)
        log(
            "GET {} returned JSON that stopped parsing at character {} of {} "
            "({}, HTTP {}). Around the break: {!r}".format(
                url,
                exc.pos,
                len(text),
                size,
                response.status_code,
                _json_break_snippet(text, exc.pos),
            )
        )
        if _json_download_is_truncated(response, exc):
            log(
                "Re-read the datafile {} times and it was still cut off. "
                "Run the script again to request a new file.".format(
                    TRUNCATED_JSON_RETRIES
                )
            )
        return
    log(
        "GET {} returned a non-JSON body (HTTP {}). First 500 chars:".format(
            url, response.status_code
        )
    )
    log((response.text or "")[:500])


def _salvage_json_array(text, error_pos):
    """Return complete objects from a JSON array that breaks at ``error_pos``.

    Returns ``None`` when ``text`` is not a JSON array. Returns a list
    (possibly empty) of the objects that ended before the break.
    """
    if not text:
        return None
    start = 0
    while start < len(text) and text[start].isspace():
        start += 1
    if start >= len(text) or text[start] != "[":
        return None

    depth = 0
    in_string = False
    escape = False
    last_object_end = None
    limit = len(text) if error_pos is None else int(error_pos)
    if limit < 0:
        limit = 0
    if limit > len(text):
        limit = len(text)

    i = start
    while i < limit:
        ch = text[i]
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch == "[" or ch == "{":
                depth += 1
            elif ch == "]" or ch == "}":
                depth -= 1
                if ch == "}" and depth == 1:
                    last_object_end = i
                elif ch == "]" and depth == 0:
                    last_object_end = i
                    break
        i += 1

    if last_object_end is None:
        return []

    chunk = text[start:last_object_end + 1]
    if not chunk.rstrip().endswith("]"):
        chunk += "]"
    try:
        data = json.loads(chunk)
    except ValueError:
        return []
    if not isinstance(data, list):
        return []
    return [item for item in data if isinstance(item, dict)]


def _download_event_list(url, headers, username, password, ssl_verify, timeout):
    """GET an async events datafile and parse it as a list of events.

    A datafile that is cut off or invalid part-way through raises
    :class:`EventsDownloadError` with whatever complete events were read
    before the break. A body that simply ends early is re-read first.
    """
    short_reads = 0
    while True:
        response = _request_get_with_retry(
            url,
            headers,
            username,
            password,
            ssl_verify,
            timeout=timeout,
        )
        if not response.ok:
            log("GET {} failed with HTTP {}".format(url, response.status_code))
            log("Response body (first 500 chars): {}".format((response.text or "")[:500]))
            response.raise_for_status()

        content = response.content or b""
        if content.startswith(b"\xef\xbb\xbf"):
            content = content[3:]
        try:
            text = content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise EventsDownloadError(
                "Events download is not UTF-8 (HTTP {}): {}".format(
                    response.status_code, exc
                )
            )

        try:
            data = json.loads(text)
            break
        except json.JSONDecodeError as exc:
            if _schedule_truncated_json_retry(
                url, response, exc, short_reads, text=text
            ):
                short_reads += 1
                continue
            salvaged = _salvage_json_array(text, exc.pos)
            if salvaged is None:
                salvaged = []
            log(
                "Events download is invalid JSON at character {} of {} "
                "(HTTP {}). Kept {} complete event(s) before the break. "
                "Around the break: {!r}".format(
                    exc.pos,
                    len(text),
                    response.status_code,
                    len(salvaged),
                    _json_break_snippet(text, exc.pos),
                )
            )
            raise EventsDownloadError(str(exc), salvaged)

    if isinstance(data, str):
        try:
            data = json.loads(data)
        except json.JSONDecodeError as exc:
            raise EventsDownloadError(str(exc), [])
    if not isinstance(data, list):
        raise RuntimeError(
            "Async events download returned non-list shape: {!r}".format(
                type(data).__name__
            )
        )
    return data


def _latest_event_timestamp(events):
    latest = ""
    for event in events or []:
        stamp = event.get("timestamp") or ""
        if stamp > latest:
            latest = stamp
    return latest


def getEventsASyncAPI(
    session_login_username,
    login_session_token,
    pce_fqdn,
    pce_port,
    api_version,
    org_id,
    api_events_url,
    ssl_verify,
    start_timestamp,
    end_timestamp,
    filename=None,
    async_timeout=None,
    sync_timeout=None,
    download_timeout=None,
):
    """Async fetch of ``/orgs/<org_id>/events`` filtered by an inclusive
    ``[start_timestamp, end_timestamp]`` window (ISO 8601 UTC strings, e.g.
    ``2026-06-08T23:59:59.000Z``). Either bound may be ``None`` to omit it.

    Unlike the older ``get*ASyncAPI`` helpers, this writes the parsed event
    list to ``filename`` as proper JSON (not a JSON-encoded string) and
    returns the same Python list — saving the caller a re-parse step.
    Pass ``filename=None`` to skip the write (used for intermediate
    half-windows).
    """
    sync_headers = {
        "Accept": "application/json",
        "Authorization": "{}:{}".format(session_login_username, login_session_token),
    }
    async_headers = {
        "Accept": "application/json",
        "Prefer": "respond-async",
        "Authorization": "{}:{}".format(session_login_username, login_session_token),
    }

    query_parts = []
    if start_timestamp:
        query_parts.append("timestamp[gte]={}".format(start_timestamp))
    if end_timestamp:
        query_parts.append("timestamp[lte]={}".format(end_timestamp))
    query = ("?" + "&".join(query_parts)) if query_parts else ""

    events_url = "{}:{}/{}/{}/{}{}".format(
        pce_fqdn, pce_port, api_version, org_id, api_events_url, query
    )
    print(events_url)

    json_response = getAsyncAPI(
        events_url,
        async_headers,
        session_login_username,
        login_session_token,
        ssl_verify,
        timeout=async_timeout,
    )

    async_job_location, async_retry_after = _validate_async_initiation(json_response, "events")
    print("sync_job_location: {}".format(async_job_location))
    print("async_retry_after: {}".format(async_retry_after))

    time.sleep(int(async_retry_after))

    async_job_full_url = "{}:{}/{}{}".format(pce_fqdn, pce_port, api_version, async_job_location)
    print("async_job_full_url: {}".format(async_job_full_url))

    job_get_response = waitForAsyncJobCompletion(
        async_job_full_url,
        sync_headers,
        session_login_username,
        login_session_token,
        ssl_verify,
        timeout=sync_timeout,
    )

    async_job_download_href = job_get_response.get("result").get("href")
    print("Job download href : {}".format(async_job_download_href))

    async_results_url = "{}:{}/{}{}".format(
        pce_fqdn, pce_port, api_version, async_job_download_href
    )
    print("async_results_url : {}".format(async_results_url))

    download_timeout_sec = (
        DEFAULT_DOWNLOAD_TIMEOUT_SEC if download_timeout is None else download_timeout
    )
    try:
        events = _download_event_list(
            async_results_url,
            sync_headers,
            session_login_username,
            login_session_token,
            ssl_verify,
            download_timeout_sec,
        )
    except EventsDownloadError as exc:
        last_ts = _latest_event_timestamp(exc.salvaged)
        can_resume = (
            exc.salvaged
            and last_ts
            and (not start_timestamp or last_ts > start_timestamp)
            and (not end_timestamp or last_ts < end_timestamp)
        )
        if not can_resume:
            raise
        print(
            "Kept {} events from the partial download through {}. "
            "Fetching the rest of the window.".format(len(exc.salvaged), last_ts)
        )
        rest = getEvents(
            session_login_username,
            login_session_token,
            pce_fqdn,
            pce_port,
            api_version,
            org_id,
            api_events_url,
            ssl_verify,
            last_ts,
            end_timestamp,
            filename=None,
            async_timeout=async_timeout,
            sync_timeout=sync_timeout,
            download_timeout=download_timeout,
        )
        events = _merge_event_lists(exc.salvaged, rest)

    if filename:
        with open(filename, "w") as json_file:
            json.dump(events, json_file, indent=2)
        print("Response saved to {}".format(filename))

    return events


# PCE async /events collection is capped around 100000 rows. 100000 or
# 100001 means the window was truncated and must be split.
ASYNC_EVENTS_CAP = 100000
_EVENTS_MIN_SPLIT_SECONDS = 2
_EVENTS_FALLBACK_START = datetime(2010, 1, 1, tzinfo=timezone.utc)


def _parse_events_ts(value):
    if not value:
        return None
    return datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(
        timezone.utc
    )


def _format_events_ts(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _merge_event_lists(left, right):
    """Concatenate event lists and drop duplicate ``href`` values."""
    merged = []
    seen = set()
    for event in (left or []) + (right or []):
        if not isinstance(event, dict):
            continue
        key = event.get("href") or id(event)
        if key in seen:
            continue
        seen.add(key)
        merged.append(event)
    merged.sort(key=lambda item: item.get("timestamp") or "")
    return merged


def getEvents(
    session_login_username,
    login_session_token,
    pce_fqdn,
    pce_port,
    api_version,
    org_id,
    api_events_url,
    ssl_verify,
    start_timestamp,
    end_timestamp,
    filename,
    sync_threshold=10000,
    async_cap=ASYNC_EVENTS_CAP,
    async_timeout=None,
    sync_timeout=None,
    download_timeout=None,
):
    """Fetch events for an inclusive ``[start_timestamp, end_timestamp]``
    window with a sync-first / async-fallback strategy.

    1. Issue a sync ``GET /events?max_results=<sync_threshold>&timestamp[gte]=...``.
    2. If the sync call returned at least ``sync_threshold`` rows, we assume
       the result was truncated and re-issue the same window through the
       async API to capture the full list. (Illumio's ``X-Total-Count``
       header on this endpoint reflects the org-wide event total, not the
       count matching the timestamp filter, so it can't be used as a
       truncation signal.) If the sync GET times out or drops after
       retries (a busy day can sit idle past ``--sync-timeout`` while the
       PCE builds 10k events), fall back to async the same way. This is
       conservative -- prefers an unnecessary async call over silently
       dropping events or aborting the day.
    3. If the async list is at the PCE cap (``async_cap``, 100000 / 100001),
       the window is halved and both halves are fetched; that repeats until
       every slice is under the cap. Halves are merged (duplicate ``href``
       dropped) and written once.

    Either path writes the final event list to ``filename`` exactly once and
    returns it as a Python list.
    """
    sync_headers = {
        "Accept": "application/json",
        "Authorization": "{}:{}".format(session_login_username, login_session_token),
    }

    query_parts = ["max_results={}".format(sync_threshold)]
    if start_timestamp:
        query_parts.append("timestamp[gte]={}".format(start_timestamp))
    if end_timestamp:
        query_parts.append("timestamp[lte]={}".format(end_timestamp))
    events_url = "{}:{}/{}/{}/{}?{}".format(
        pce_fqdn, pce_port, api_version, org_id, api_events_url, "&".join(query_parts)
    )
    print("SYNC: {}".format(events_url))

    events = []
    needs_async = False
    try:
        response = _request_get_with_retry(
            events_url,
            sync_headers,
            session_login_username,
            login_session_token,
            ssl_verify,
            timeout=sync_timeout,
        )
    except _TRANSIENT_REQUEST_EXCEPTIONS as exc:
        print(
            "SYNC events GET failed after retries ({}); "
            "falling back to ASYNC for the full window".format(exc)
        )
        needs_async = True
    else:
        if not response.ok:
            print("Sync events GET failed with HTTP {}".format(response.status_code))
            print("Response body (first 500 chars): {}".format(response.text[:500]))
            response.raise_for_status()

        try:
            events = response.json()
        except ValueError:
            print("Sync events GET returned non-JSON body (first 500 chars):")
            print(response.text[:500])
            raise

        if not isinstance(events, list):
            raise RuntimeError(
                "Sync events GET returned non-list shape: {!r}".format(
                    type(events).__name__
                )
            )

        # Truncation signal: if we got back >= max_results events, assume
        # there are more and route to async. False positives just cost extra
        # polling latency, which is acceptable; false negatives would
        # silently drop events, which is not.
        needs_async = len(events) >= sync_threshold
        if needs_async:
            print(
                "SYNC returned {} events (>= max_results={}) -- assuming "
                "truncated, switching to ASYNC for full list".format(
                    len(events), sync_threshold
                )
            )
        else:
            print(
                "SYNC returned {} events (below threshold; treating as "
                "complete)".format(len(events))
            )

    if needs_async:
        try:
            events = getEventsASyncAPI(
                session_login_username,
                login_session_token,
                pce_fqdn,
                pce_port,
                api_version,
                org_id,
                api_events_url,
                ssl_verify,
                start_timestamp,
                end_timestamp,
                filename=None,
                async_timeout=async_timeout,
                sync_timeout=sync_timeout,
                download_timeout=download_timeout,
            )
        except EventsDownloadError as exc:
            print(
                "ASYNC events download could not be read as JSON ({}); "
                "splitting the window and fetching both halves.".format(exc)
            )
            split = _fetch_events_halves(
                session_login_username,
                login_session_token,
                pce_fqdn,
                pce_port,
                api_version,
                org_id,
                api_events_url,
                ssl_verify,
                start_timestamp,
                end_timestamp,
                sync_threshold,
                async_cap,
                len(exc.salvaged),
                async_timeout=async_timeout,
                sync_timeout=sync_timeout,
                download_timeout=download_timeout,
            )
            if split is None:
                raise
            events = split
        print("ASYNC returned {} events".format(len(events)))
        if len(events) >= async_cap:
            split = _fetch_events_halves(
                session_login_username,
                login_session_token,
                pce_fqdn,
                pce_port,
                api_version,
                org_id,
                api_events_url,
                ssl_verify,
                start_timestamp,
                end_timestamp,
                sync_threshold,
                async_cap,
                len(events),
                async_timeout=async_timeout,
                sync_timeout=sync_timeout,
                download_timeout=download_timeout,
            )
            if split is not None:
                events = split

    if filename:
        with open(filename, "w") as json_file:
            json.dump(events, json_file, indent=2)
        print("Response saved to {}".format(filename))

    return events


def _fetch_events_halves(
    session_login_username,
    login_session_token,
    pce_fqdn,
    pce_port,
    api_version,
    org_id,
    api_events_url,
    ssl_verify,
    start_timestamp,
    end_timestamp,
    sync_threshold,
    async_cap,
    count,
    async_timeout=None,
    sync_timeout=None,
    download_timeout=None,
):
    """Re-fetch a capped window as two halves. Returns merged events or None."""
    start_dt = _parse_events_ts(start_timestamp) or _EVENTS_FALLBACK_START
    end_dt = _parse_events_ts(end_timestamp)
    if end_dt is None or end_dt <= start_dt:
        print(
            "WARNING: async events at {} (cap {}) but the window cannot be "
            "split; results may be truncated.".format(count, async_cap)
        )
        return None
    span = (end_dt - start_dt).total_seconds()
    if span < (2 * _EVENTS_MIN_SPLIT_SECONDS):
        print(
            "WARNING: async events at {} (cap {}) and window is too short "
            "to split further; results may be truncated.".format(count, async_cap)
        )
        return None
    mid = start_dt + (end_dt - start_dt) / 2
    mid_iso = _format_events_ts(mid)
    print(
        "ASYNC hit {}-event cap ({}); splitting {} .. {} at {}".format(
            async_cap,
            count,
            start_timestamp or _format_events_ts(start_dt),
            end_timestamp,
            mid_iso,
        )
    )
    left = getEvents(
        session_login_username,
        login_session_token,
        pce_fqdn,
        pce_port,
        api_version,
        org_id,
        api_events_url,
        ssl_verify,
        start_timestamp,
        mid_iso,
        filename=None,
        sync_threshold=sync_threshold,
        async_cap=async_cap,
        async_timeout=async_timeout,
        sync_timeout=sync_timeout,
        download_timeout=download_timeout,
    )
    right = getEvents(
        session_login_username,
        login_session_token,
        pce_fqdn,
        pce_port,
        api_version,
        org_id,
        api_events_url,
        ssl_verify,
        mid_iso,
        end_timestamp,
        filename=None,
        sync_threshold=sync_threshold,
        async_cap=async_cap,
        async_timeout=async_timeout,
        sync_timeout=sync_timeout,
        download_timeout=download_timeout,
    )
    merged = _merge_event_lists(left, right)
    print(
        "  Merged halves: {} + {} -> {} unique events".format(
            len(left or []), len(right or []), len(merged)
        )
    )
    return merged


def postAPI(url, headers, username, password, ssl_verify, timeout=None, json_payload=None):
    """
    Function to run POST API with headers once user is authenticated.

    Transient connection failures (reset, timeout, etc.) are retried for the
    API-call attempt budget, with doubling waits before giving up.

    Parameters:
    - url (str): The API endpoint URL 
    - headers
    - username (str): The username for basic authentication.
    - password (str): The password for basic authentication.
    - ssl_verify (boolean) : True or False - True does SSL verification, False does not do SSL Verification
    - timeout (float, optional): seconds; default 1 minute. ``0`` disables.
    - json_payload (dict, optional): JSON body. Omit for an empty POST.
    
    Returns:
    - parsed JSON response
    """
    response = _request_with_retry(
        "POST",
        url,
        headers,
        username,
        password,
        ssl_verify,
        json_payload=json_payload,
        timeout=timeout,
    )
    return response.json()


def putAPI(url, headers, username, password, ssl_verify, json_payload=None, timeout=None):
    """PUT with HTTP basic auth. Honors the global proxy and connection retries.

    Returns the raw ``requests.Response`` so callers can handle 204 (empty
    body) and per-row 4xx without this helper raising. Transient connection
    failures are retried; HTTP 429 is left to the caller.

    ``timeout`` is optional seconds (default 1 minute). ``0`` disables.
    """
    return _request_with_retry(
        "PUT",
        url,
        headers,
        username,
        password,
        ssl_verify,
        json_payload=json_payload,
        timeout=timeout,
    )


def load_pce_config_form(config_file):
    """Read the plaintext PCE fields of a config file for the runner UI.

    The password is never returned and the saved username is not read.
    ``has_credentials`` is true when a ``[Credentials]`` section is present.
    This does not print and does not change the process-wide proxy.
    """
    path = os.path.abspath(config_file)
    loaded = {
        'path': path,
        'exists': os.path.isfile(path),
        'has_credentials': False,
        'username': '',
        'authenticate_url': '',
        'ssl_verify': False,
        'pce_fqdn': '',
        'pce_port': '',
        'api_version': '',
        'org_id': '',
        'service_account': False,
        'http_proxy': False,
        'proxy_url': '',
        'proxy_port': '',
    }
    if not loaded['exists']:
        return loaded
    parser = configparser.ConfigParser()
    try:
        parser.read(path)
    except configparser.Error:
        return loaded
    if parser.has_section('Credentials') and all(
        parser.has_option('Credentials', key) for key in ('key', 'username', 'password')
    ):
        loaded['has_credentials'] = True
    if parser.has_section('PCE'):
        loaded['authenticate_url'] = parser.get('PCE', 'authenticate_url', fallback='').strip()
        loaded['ssl_verify'] = parser.getboolean('PCE', 'ssl_verify', fallback=False)
        loaded['pce_fqdn'] = parser.get('PCE', 'pce_fqdn', fallback='').strip()
        loaded['pce_port'] = parser.get('PCE', 'pce_port', fallback='').strip()
        loaded['api_version'] = parser.get('PCE', 'api_version', fallback='').strip()
        loaded['org_id'] = parser.get('PCE', 'org_id', fallback='').strip()
        loaded['service_account'] = parser.getboolean(
            'PCE', 'service_account', fallback=False
        )
    if parser.has_section('Proxy'):
        loaded['http_proxy'] = parser.getboolean('Proxy', 'http_proxy', fallback=False)
        loaded['proxy_url'] = parser.get('Proxy', 'proxy_url', fallback='').strip()
        loaded['proxy_port'] = parser.get('Proxy', 'proxy_port', fallback='').strip()
    return loaded


def write_pce_config(authenticate_url, ssl_verify, pce_fqdn, pce_port, api_version, org_id, service_account,
                     http_proxy=False, proxy_url='', proxy_port='', config_file=None,
                     username=None, password=None, replace_credentials=False):
    """Write a PCE config file without prompting.

    Other sections already in the file (for example ``[EventsReview]``) are
    kept. When ``replace_credentials`` is true and both ``username`` and
    ``password`` are non-empty, they replace the encrypted ``[Credentials]``
    section. Otherwise the saved credentials are left as they are.
    """
    target_file = config_file or CONFIG_FILE
    os.makedirs(os.path.dirname(os.path.abspath(target_file)), exist_ok=True)
    config = configparser.ConfigParser()
    if os.path.isfile(target_file):
        config.read(target_file)

    if replace_credentials and username and password:
        key = Random.new().read(32)

        iv = Random.new().read(AES.block_size)
        cipher = AES.new(key, AES.MODE_CBC, iv)
        encrypted_username = iv + cipher.encrypt(pad(username))

        iv = Random.new().read(AES.block_size)
        cipher = AES.new(key, AES.MODE_CBC, iv)
        encrypted_password = iv + cipher.encrypt(pad(password))

        if not config.has_section('Credentials'):
            config.add_section('Credentials')

        config.set('Credentials', 'key', base64.b64encode(key).decode('ascii'))
        config.set('Credentials', 'username', base64.b64encode(encrypted_username).decode('ascii'))
        config.set('Credentials', 'password', base64.b64encode(encrypted_password).decode('ascii'))

    if not config.has_section('PCE'):
        config.add_section('PCE')

    config.set('PCE', 'service_account', str(service_account))
    config.set('PCE', 'authenticate_url', authenticate_url)
    config.set('PCE', 'ssl_verify', str(ssl_verify))
    config.set('PCE', 'pce_fqdn', pce_fqdn)
    config.set('PCE', 'pce_port', pce_port)
    config.set('PCE', 'api_version', api_version)
    config.set('PCE', 'org_id', org_id)
    config.set('PCE', 'api_labels_url', "labels")
    config.set('PCE', 'labels_filename', "labels.json")
    config.set('PCE', 'api_workloads_url', "workloads")
    config.set('PCE', 'workloads_filename', "workloads.json")
    config.set('PCE', 'api_vens_url', "vens")
    config.set('PCE', 'vens_filename', "vens.json")
    config.set('PCE', 'api_traffic_query_url', "traffic_flows/async_queries")
    config.set('PCE', 'traffic_query_filename', "traffic_query.json")
    config.set('PCE', 'api_active_rulesets_url', "sec_policy/active/rule_sets")
    config.set('PCE', 'active_rulesets_filename', "active_rulesets.json")
    config.set('PCE', 'api_draft_rulesets_url', "sec_policy/draft/rule_sets")
    config.set('PCE', 'draft_rulesets_filename', "draft_rulesets.json")
    config.set('PCE', 'api_label_groups_url', "sec_policy/draft/label_groups")
    config.set('PCE', 'label_groups_filename', "label_groups.json")
    config.set('PCE', 'api_ip_lists_url', "sec_policy/active/ip_lists")
    config.set('PCE', 'ip_lists_filename', "ip_lists.json")

    if not config.has_section('Proxy'):
        config.add_section('Proxy')
    config.set('Proxy', 'http_proxy', str(bool(http_proxy)).lower())
    config.set('Proxy', 'proxy_url', proxy_url or '')
    config.set('Proxy', 'proxy_port', str(proxy_port) if proxy_port else '')

    with open(target_file, 'w') as handle:
        config.write(handle)
    return target_file


def _prompt_stored_credentials(target_file):
    """Ask on stdin whether to replace credentials. Returns ``(user, password, replace)``."""
    config = configparser.ConfigParser()
    if os.path.isfile(target_file):
        config.read(target_file)
    if config.has_section('Credentials'):
        update_creds = input("Do you want to update existing credentials? (yes/no): ").lower()
        if update_creds != 'yes':
            print("Keeping existing credentials...")
            return None, None, False
        username = input("Enter your username: ")
        password = getpass.getpass("Enter your password: ")
        return username, password, True
    username = input("Enter your username: ")
    password = getpass.getpass("Enter your password: ")
    return username, password, True


def store_credentials_and_config(authenticate_url, ssl_verify, pce_fqdn, pce_port, api_version, org_id, service_account,
                                  http_proxy=False, proxy_url='', proxy_port='', config_file=None):
    """Store encrypted credentials and PCE configuration parameters.

    ``config_file`` selects the target file and defaults to the read-only
    ``config_readonly/config_readonly.cfg``. Pass ``ADMIN_CONFIG_FILE`` to write the privileged
    admin config instead.
    """
    target_file = config_file or CONFIG_FILE
    username, password, replace_credentials = _prompt_stored_credentials(target_file)
    write_pce_config(
        authenticate_url, ssl_verify, pce_fqdn, pce_port, api_version, org_id,
        service_account, http_proxy=http_proxy, proxy_url=proxy_url,
        proxy_port=proxy_port, config_file=target_file, username=username,
        password=password, replace_credentials=replace_credentials,
    )
    print("Configuration stored successfully in {}".format(target_file))

def store_credentials_and_config_service_account(authenticate_url, ssl_verify, pce_fqdn, pce_port, api_version, org_id, service_account,
                                                  http_proxy=False, proxy_url='', proxy_port='', config_file=None):
    """Store encrypted credentials and PCE configuration parameters.

    ``config_file`` selects the target file and defaults to the read-only
    ``config_readonly/config_readonly.cfg``. Pass ``ADMIN_CONFIG_FILE`` to write the privileged
    admin config instead. The stored layout matches
    :func:`store_credentials_and_config`; ``service_account`` is recorded in
    the ``[PCE]`` section either way.
    """
    store_credentials_and_config(
        authenticate_url, ssl_verify, pce_fqdn, pce_port, api_version, org_id,
        service_account, http_proxy=http_proxy, proxy_url=proxy_url,
        proxy_port=proxy_port, config_file=config_file,
    )


def get_credentials_and_config(config_file=None):
    """Retrieve encrypted credentials and configuration.

    ``config_file`` defaults to the read-only ``config_readonly/config_readonly.cfg`` used by
    every reporting script in ``py_scripts/``. The write/admin scripts pass
    ``ADMIN_CONFIG_FILE`` (via :func:`get_admin_credentials_and_config`) to
    load the privileged account from ``config_admin/config_admin.cfg`` instead.

    Returns the config dict, or ``None`` when the file is missing or cannot
    be parsed.
    """
    resolved_file = config_file or CONFIG_FILE

    if not os.path.isfile(resolved_file):
        print("Config file not found: {}".format(resolved_file))
        return None

    print("Loaded config: {}".format(resolved_file))

    config = configparser.ConfigParser()
    config.read(resolved_file)

    try:
        key = base64.b64decode(config.get('Credentials', 'key'))
        encrypted_username = base64.b64decode(config.get('Credentials', 'username'))
        encrypted_password = base64.b64decode(config.get('Credentials', 'password'))

        iv = encrypted_username[:AES.block_size]
        cipher = AES.new(key, AES.MODE_CBC, iv)
        username = unpad(cipher.decrypt(encrypted_username[AES.block_size:])).decode('utf-8')

        iv = encrypted_password[:AES.block_size]
        cipher = AES.new(key, AES.MODE_CBC, iv)
        password = unpad(cipher.decrypt(encrypted_password[AES.block_size:])).decode('utf-8')

        config_params = {
            'username': username,
            'password': password,
            'authenticate_url': config.get('PCE', 'authenticate_url'),
            'ssl_verify': config.getboolean('PCE', 'ssl_verify'),
            'pce_fqdn': config.get('PCE', 'pce_fqdn'),
            'pce_port': config.get('PCE', 'pce_port'),
            'api_version': config.get('PCE', 'api_version'),
            'org_id': config.get('PCE', 'org_id'),
            'api_labels_url': config.get('PCE', 'api_labels_url'),
            'labels_filename': config.get('PCE', 'labels_filename'),
            'api_workloads_url': config.get('PCE', 'api_workloads_url'),
            'workloads_filename': config.get('PCE', 'workloads_filename'),
            'api_vens_url': config.get('PCE', 'api_vens_url'),
            'vens_filename': config.get('PCE', 'vens_filename'),
            'api_traffic_query_url': config.get('PCE', 'api_traffic_query_url'),
            'traffic_query_filename': config.get('PCE', 'traffic_query_filename'),
            'api_active_rulesets_url': config.get('PCE', 'api_active_rulesets_url'),
            'active_rulesets_filename': config.get('PCE', 'active_rulesets_filename'),
            'api_draft_rulesets_url': config.get('PCE', 'api_draft_rulesets_url'),
            'draft_rulesets_filename': config.get('PCE', 'draft_rulesets_filename'),
            'api_label_groups_url': config.get('PCE', 'api_label_groups_url'),
            'label_groups_filename': config.get('PCE', 'label_groups_filename'),
            'api_ip_lists_url': config.get(
                'PCE', 'api_ip_lists_url', fallback='sec_policy/active/ip_lists'
            ),
            'ip_lists_filename': config.get(
                'PCE', 'ip_lists_filename', fallback='ip_lists.json'
            ),
            'service_account': config.getboolean('PCE', 'service_account', fallback=False)
        }

        # Proxy section is optional for backwards compatibility with older
        # Config files that predate the [Proxy] section.
        http_proxy_enabled = config.getboolean('Proxy', 'http_proxy', fallback=False)
        proxy_url = config.get('Proxy', 'proxy_url', fallback='').strip()
        proxy_port = config.get('Proxy', 'proxy_port', fallback='').strip()
        config_params['http_proxy'] = http_proxy_enabled
        config_params['proxy_url'] = proxy_url
        config_params['proxy_port'] = proxy_port
        proxies = build_proxies(http_proxy_enabled, proxy_url, proxy_port)
        config_params['proxies'] = proxies
        set_proxies(proxies)
        if http_proxy_enabled and proxies.get("https"):
            print(
                "HTTP proxy enabled: {} -> {}".format(
                    proxy_url + ":" + proxy_port, proxies["https"]
                )
            )
        else:
            # Explicit empty proxy dict also bypasses HTTP(S)_PROXY from the env.
            print("HTTP proxy disabled (direct; env HTTP(S)_PROXY ignored)")

        # EventsReview section is optional. Drivers that don't consume these
        # keys (every script other than Events_PCE_Report_Daily today) simply
        # ignore them, so older config files without the section keep
        # working unchanged.
        raw_event_types = config.get(
            'EventsReview', 'important_event_types', fallback=''
        )
        important_event_types = [
            tok.strip() for tok in raw_event_types.split(',') if tok.strip()
        ]
        god_account = config.get('EventsReview', 'god_account', fallback='').strip()
        config_params['important_event_types'] = important_event_types
        config_params['god_account'] = god_account

        return config_params

    except (configparser.NoSectionError, configparser.NoOptionError) as e:
        print("Error reading config {}: {}".format(resolved_file, e))
        return None


def get_admin_credentials_and_config(config_file=None):
    """Load the privileged admin config from ``config_admin/config_admin.cfg``.

    The toolkit keeps two separate PCE accounts: the read-only account in
    ``config_readonly/config_readonly.cfg`` used by the reporting scripts in ``py_scripts/``,
    and the privileged account in ``config_admin/config_admin.cfg`` used by the
    write scripts in ``py_scripts_admin/``. The admin file is a full
    standalone config in the same format -- nothing is inherited from the
    read-only one.

    There is deliberately no fallback to ``config_readonly/config_readonly.cfg``: falling back
    would silently push writes with the read-only account and surface as
    confusing HTTP 403s. Returns ``None`` on failure so callers decide
    whether to abort.
    """
    resolved_file = config_file or ADMIN_CONFIG_FILE
    config = get_credentials_and_config(resolved_file)
    if not config:
        print("")
        print("The admin config is required for PCE write operations.")
        print("Expected at: {}".format(resolved_file))
        print("Create it with: python core_py/create_config_file.py --admin")
        print("The read-only config ({}) is never used for writes.".format(CONFIG_FILE))
    return config

# NOTE: pad/unpad are defined earlier in the module; the duplicate definitions
# below are kept as no-op re-exports so any code that relied on them being
# present in this part of the module still works.
pad = pad  # noqa: F811
unpad = unpad  # noqa: F811

def get_label_name(label_href):
    """Get label name from label href."""
    try:
        with open('labels.json', 'r') as json_file:
            raw_data = json_file.read()
            if isinstance(raw_data, str):
                data = json.loads(raw_data)

            if isinstance(data, str):
                data = json.loads(data)

        for label in data:
            if label.get('href') == label_href:
                return label.get('value')

        with open('label_groups.json', 'r') as json_file:
            raw_data = json_file.read()
            if isinstance(raw_data, str):
                data = json.loads(raw_data)

            if isinstance(data, str):
                data = json.loads(data)
        for label_group in data:
            print(label_group.get('href'))
            print (label_group.get(''))
            print(label_href)
            if label_group.get('href') == label_href:
                return label_group.get('name')
        return None
        
    except Exception as e:
        print("Error in get_label_name: {}".format(e))
        return None

def get_label_href(label_name):
    """Get label href from label name."""
    try:
        # Read the JSON file
        with open('labels.json', 'r') as json_file:
            data = json.load(json_file)
        
        # Find the label with the given name
        for label in data:
            if label.get('value') == label_name:
                return label.get('href')
        
        # If label is not found, return None
        return None
        
    except IOError as e:
        print("Error reading file: {}".format(e))
        return None
    except ValueError as e:
        print("Error parsing JSON: {}".format(e))
        return None
    except Exception as e:
        print("An unexpected error occurred: {}".format(e))
        return None
    

def get_label_href(label_name):
    """Get label href from label name."""
    try:
        # Read the JSON file
        with open('labels.json', 'r') as json_file:
            data = json.load(json_file)
        
        # Find the label with the given name
        for label in data:
            if label.get('value') == label_name:
                return label.get('href')
        
        # If label is not found, return None
        return None
        
    except IOError as e:
        print("Error reading file: {}".format(e))
        return None
    except ValueError as e:
        print("Error parsing JSON: {}".format(e))
        return None
    except Exception as e:
        print("An unexpected error occurred: {}".format(e))
        return None

def get_label_or_group_name(href):
    """Get name from either labels.json or label_groups.json based on the href."""
    try:
        # Check if it's a label group
        if 'label_groups' in href:
            print("\nDebug: Looking up label group in label_groups.json")
            print("Debug: Looking for href:", href)
            with open('label_groups.json', 'r') as json_file:
                raw_data = json_file.read()
                if isinstance(raw_data, str):
                    data = json.loads(raw_data)
                if isinstance(data, str):
                    data = json.loads(data)
                
                print("Debug: Number of label groups found:", len(data))
                
                # Convert active href to draft href for comparison
                draft_href = href.replace('/active/', '/draft/')
                active_href = href.replace('/draft/', '/active/')
                
                for group in data:
                    group_href = group.get('href')
                    if group_href in [href, draft_href, active_href]:
                        print("Debug: Found matching group:", group)
                        return group.get('name')
                print("Debug: No matching group found for href:", href)
                print("Debug: Available hrefs:", [g.get('href') for g in data])
        # If it's a regular label
        else:
            return get_label_name(href)
        
        return "UNKNOWN"
    except Exception as e:
        print("Error getting label/group name: {}".format(e))
        traceback.print_exc()
        return "UNKNOWN"

def extract_ruleset_info(sync_first=False):
    """Extract ruleset information. Set sync_first=True to sync labels before processing."""
    try:
        if sync_first:
            sync_labels()
        
        with open('active_rulesets.json', 'r') as json_file:
            raw_data = json_file.read()
            if isinstance(raw_data, str):
                data = json.loads(raw_data)

            if isinstance(data, str):
                data = json.loads(data)
            
            if not isinstance(data, list):
                data = [data]
            
        all_combinations = []
        
        for ruleset in data:
            # Process each rule in the ruleset
            for rule in ruleset.get("rules", []):
                # Determine flow direction and policy decision
                flow_direction = "inbound" if rule.get("ingress_services") else "outbound"
                policy_decision = "allow"  # Default as Illumio uses allowlist model
                
                # Process providers (source in outbound, destination in inbound)
                providers = rule.get("providers", [])
                for provider in providers:
                    provider_href = provider.get("label", {}).get("href", "")
                    provider_name = get_label_or_group_name(provider_href)
                    
                    # Process consumers (destination in outbound, source in inbound)
                    consumers = rule.get("consumers", [])
                    for consumer in consumers:
                        consumer_href = consumer.get("label", {}).get("href", "")
                        consumer_name = get_label_or_group_name(consumer_href)
                        
                        # Create combination based on flow direction
                        if flow_direction == "outbound":
                            combination = {
                                "source": {
                                    "href": provider_href,
                                    "name": provider_name
                                },
                                "destination": {
                                    "href": consumer_href,
                                    "name": consumer_name
                                },
                                "flow_direction": flow_direction,
                                "policy_decision": policy_decision,
                                "ruleset_name": ruleset.get("name", ""),
                                "rule_href": rule.get("href", "")
                            }
                        else:  # inbound
                            combination = {
                                "source": {
                                    "href": consumer_href,
                                    "name": consumer_name
                                },
                                "destination": {
                                    "href": provider_href,
                                    "name": provider_name
                                },
                                "flow_direction": flow_direction,
                                "policy_decision": policy_decision,
                                "ruleset_name": ruleset.get("name", ""),
                                "rule_href": rule.get("href", "")
                            }
                        
                        all_combinations.append(combination)
        
        # Save to JSON file
        output_file = 'ruleset_combinations.json'
        with open(output_file, 'w') as f:
            json.dump(all_combinations, f, indent=2)
        print("\nSaved {} combinations to {}".format(len(all_combinations), output_file))
        
        # Print summary of combinations
        print("\nCombinations Summary:")
        for i, combo in enumerate(all_combinations, 1):
            print("\nCombination {}:".format(i))
            print("Ruleset: {}".format(combo["ruleset_name"]))
            print("Rule: {}".format(combo["rule_href"]))
            print("Source: {} ({})".format(combo["source"]["name"], combo["source"]["href"]))
            print("Destination: {} ({})".format(combo["destination"]["name"], combo["destination"]["href"]))
            print("Flow Direction: {}".format(combo["flow_direction"]))
            print("Policy Decision: {}".format(combo["policy_decision"]))
            print("-" * 50)
        
        return all_combinations
            
    except IOError as e:
        print("Error reading file: {}".format(e))
        return []
    except ValueError as e:
        print("Error parsing JSON: {}".format(e))
        return []
    except Exception as e:
        print("An unexpected error occurred: {}".format(e))
        traceback.print_exc()
        return []

# Make the function available at module level
extract_ruleset_info = extract_ruleset_info

def authenticate_and_get_tokens(config):
    """
    Authenticate with the PCE and get the necessary tokens based on authentication type
    
    Args:
        config (dict): Configuration dictionary containing all necessary parameters
        
    Returns:
        tuple: (session_login_username, login_session_token, base_api_url) or (None, None, None) on failure
    """
    if not config:
        print("Failed to retrieve credentials and configuration")
        return None, None, None

    print("Debug Configuration:")
    print("service_account:", config.get('service_account'))
    print("username:", config.get('username'))
    print("authenticate_url:", config.get('authenticate_url'))

    # Check if using service account
    if not config.get('service_account', False):
        print("Using regular authentication flow")
        # Get session auth token
        session_auth = getSessionAuthToken(
            url=config['authenticate_url'],
            username=config['username'],
            password=config['password'],
            ssl_verify=config['ssl_verify']
        )

        if not session_auth:
            print("Failed to get authentication token")
            return None, None, None

        print("Session Auth Token:", session_auth)

        # Construct user login URL
        user_login_url = "{}:{}/{}/users/login".format(
            config['pce_fqdn'],
            config['pce_port'],
            config['api_version']
        )
        print("User login url:", user_login_url)

        # Get login info
        login_info_json = getLoginInfo(user_login_url, session_auth, config['ssl_verify'])
        if not login_info_json:
            print("Failed to get login information")
            return None, None, None

        print("Login info:", login_info_json)

        session_login_username, login_session_token = parseLoginInfo(login_info_json)
    else:
        print("Using service account authentication")
        session_login_username = config['username']
        login_session_token = config['password']

    # Construct the base API URL
    base_api_url = "{}:{}/{}".format(
        config['pce_fqdn'],
        config['pce_port'],
        config['api_version']
    )

    return session_login_username, login_session_token, base_api_url
