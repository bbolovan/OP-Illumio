"""Overall completion for a script run.

Percentage is completed actions divided by planned actions.
Zero completed actions is 0%. Every planned action completed is 100%.

Each update prints one line the script runner reads:

    PROGRESS <done>/<total> <percent>% <action>

The same line stays in the log so a run can be followed without the window.
"""

import re
import threading


PROGRESS_RE = re.compile(
    r"^PROGRESS (?P<done>\d+)/(?P<total>\d+) (?P<percent>\d+)%(?: (?P<action>.*))?$"
)


def completion_percent(done, total):
    """Integer percent. 0 completed is 0%. All completed is 100%."""
    done = int(done or 0)
    total = int(total or 0)
    if total <= 0 or done <= 0:
        return 0
    if done >= total:
        return 100
    return (done * 100) // total


def parse_progress_line(line):
    """Return the progress fields from one stdout line, or None."""
    if not line:
        return None
    match = PROGRESS_RE.match(line.strip())
    if not match:
        return None
    return {
        "done": int(match.group("done")),
        "total": int(match.group("total")),
        "percent": int(match.group("percent")),
        "action": (match.group("action") or "").strip(),
    }


def running_status_text(jobs):
    """Status-bar text for the script runner. No jobs is Idle."""
    items = list(jobs or [])
    if not items:
        return "Idle"
    parts = []
    for job in items:
        name = job.get("basename") or "script"
        progress = job.get("progress") or {}
        done = int(progress.get("done") or 0)
        total = int(progress.get("total") or 0)
        percent = progress.get("percent")
        if percent is None:
            percent = completion_percent(done, total)
        action = (progress.get("action") or "").strip()
        if total:
            piece = "{} {}% ({}/{})".format(name, percent, done, total)
        else:
            piece = "{} {}%".format(name, percent)
        if action:
            piece += " " + action
        parts.append(piece)
    return "Running " + " · ".join(parts)


def running_window_title(base_title, jobs):
    """Window title for the script runner.

    With no jobs, the title stays the runner name. While scripts run, their
    names are appended so the window shows what is in progress.
    """
    base = (base_title or "").strip() or "Illumio PCE scripts"
    names = []
    seen = set()
    for job in jobs or []:
        name = (job.get("basename") or "").strip()
        if not name or name in seen:
            continue
        seen.add(name)
        names.append(name)
    if not names:
        return base
    return "{} — {}".format(base, ", ".join(names))


class RunProgress(object):
    """Track planned actions and print the overall percent as each one finishes.

    ``on_update(done, total, percent, action)`` runs after each printed line.
    The Express Check sync uses it to publish the same percent on the page.
    """

    def __init__(self, actions, on_update=None):
        self.actions = [str(item) for item in (actions or [])]
        self.total = len(self.actions)
        self.done = 0
        self.current = self.actions[0] if self.actions else ""
        self.extra_label = ""
        self.on_update = on_update
        self._last_percent = None
        self._lock = threading.Lock()
        self._emit(force=True)

    def percent(self):
        return completion_percent(self.done, self.total)

    def add(self, count, label=""):
        """Plan more actions once the count is known (one per workload, day, file)."""
        count = int(count or 0)
        if count < 1:
            return
        with self._lock:
            self.total += count
            if label:
                self.extra_label = str(label)
            self._emit(force=True)

    def complete(self, label=""):
        """Mark one planned action finished."""
        with self._lock:
            if self.done < self.total:
                self.done += 1
            if label:
                self.current = str(label)
            elif 0 < self.done <= len(self.actions):
                self.current = self.actions[self.done - 1]
            elif self.extra_label:
                self.current = self.extra_label
            self._emit()

    def finish(self):
        """Mark every planned action complete (a run that had nothing left to do)."""
        with self._lock:
            self.done = self.total
            if self.actions and not self.current:
                self.current = self.actions[-1]
            self._emit(force=True)

    def _emit(self, force=False):
        percent = completion_percent(self.done, self.total)
        if (
            not force
            and percent == self._last_percent
            and self.done != self.total
        ):
            return
        self._last_percent = percent
        action = self.current or ""
        line = "PROGRESS {}/{} {}% {}".format(
            self.done, self.total, percent, action
        ).rstrip()
        print(line, flush=True)
        callback = self.on_update
        if callback is None:
            return
        try:
            callback(self.done, self.total, percent, action)
        except Exception as exc:
            print("WARN: progress update failed: {}".format(exc), flush=True)
