# SPDX-License-Identifier: AGPL-3.0-or-later
"""What was done to the platform, and when: `.noah/history.jsonl` (DESIGN.md U19).

Written by the commands themselves, so that it is the same whether they were
started in a terminal or from the web interface. Never an argument: some carry
secrets.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import time
import uuid
from pathlib import Path

import click

from Scripts.utils.unattended import state_dir

#: Turned off by the tests, which run commands from the repository itself.
ENABLED = True
#: Command to what it did, in words.
TITLES = {
    "install": "Installation", "uninstall": "Removal of the platform",
    "cluster bootstrap": "Install the cluster", "cluster destroy": "Reset the cluster",
    "cluster add-nodes": "Add servers", "cluster verify": "Check the applications",
    "cluster welcome-mail": "Send the welcome mail", "cluster clean-dns": "Delete the domain records",
    "garage admin init": "Create the storage keys", "garage admin set-cloud": "Record the provider account",
    "garage infra init": "Prepare OpenTofu", "garage infra plan": "Work out the machines",
    "garage infra apply": "Create or change the machines", "garage infra destroy": "Delete the machines",
    "garage infra power": "Start or stop the machines", "garage nat": "Connect the storage machines",
    "garage deploy": "Install the storage", "garage provision": "Create the storage buckets",
    "setup initialize": "Prepare this machine", "setup reset": "Reset this machine",
    "setup gitops": "Write the configuration", "setup publish": "Publish the configuration to Git",
    "secrets init": "Create the cluster key", "secrets apply": "Send the secrets to the cluster",
    "secrets rotate": "Renew secrets", "backup run": "Back up", "backup restore": "Restore",
}
_run = ""  # the record this process is writing


def _file(root: Path) -> Path:
    return root / ".noah" / "history.jsonl"


def _write(root: Path, **entry) -> None:
    if not ENABLED:
        return
    with contextlib.suppress(OSError):  # a full disk must not stop the command as well
        state_dir(root)
        descriptor = os.open(_file(root), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(descriptor, "a") as handle:
            handle.write(json.dumps({**entry, "at": time.time()}) + "\n")


def phase(name: str) -> None:
    """A part of the current command, which ends when the next one starts."""
    if _run:
        # "NOAH bootstrap — phase 2, install..." in the playbooks
        title = re.sub(r"^.*phase \d+, ", "", name)
        _write(Path.cwd(), id=_run, phase=title[:1].upper() + title[1:])


@contextlib.contextmanager
def recorded(root: Path, command: str, subject: str = ""):
    """Record the start and the end of a command. One started by another is a step of it."""
    global _run
    parent, previous = os.environ.get("NOAH_RUN", ""), _run
    _run = uuid.uuid4().hex[:12]
    os.environ["NOAH_RUN"] = _run
    _write(root, id=_run, parent=parent, command=command, subject=subject)
    result = "done"
    try:
        yield
    except SystemExit as exc:
        # 3: the plan was not approved (runner.NOT_APPROVED). 130: Ctrl-C.
        result = {None: "done", 0: "done", 3: "stopped", 130: "stopped"}.get(exc.code, "failed")
        raise
    except (KeyboardInterrupt, click.Abort):
        result = "stopped"
        raise
    except BaseException:
        result = "failed"
        raise
    finally:
        _write(root, id=_run, result=result)
        _run = previous
        if parent:
            os.environ["NOAH_RUN"] = parent
        else:
            del os.environ["NOAH_RUN"]


def read(root: Path, busy: bool) -> list[dict]:
    """The commands started on their own, newest first, each with its steps.

    `busy`: something is running now. Otherwise, a command without an end was
    killed, or the machine stopped.
    """
    if not _file(root).exists():
        return []
    runs: dict[str, dict] = {}
    for line in _file(root).read_text(encoding="utf-8").splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue  # cut by a power failure
        run = runs.get(entry["id"])
        if "command" in entry:
            title = TITLES.get(entry["command"], entry["command"])
            runs[entry["id"]] = {
                "title": f"{title}: {entry['subject'].capitalize()}" if entry["subject"] else title,
                "start": entry["at"], "end": None, "state": "", "steps": [], "parent": entry["parent"]}
        elif run and "phase" in entry:
            _finish_last(run, entry["at"], "done")
            run["steps"].append({"title": entry["phase"], "start": entry["at"], "end": None,
                                 "state": "", "steps": []})
        elif run:
            run["end"], run["state"] = entry["at"], entry["result"]
            _finish_last(run, entry["at"], entry["result"])
    top = []
    for run in runs.values():
        parent = runs.get(run["parent"])
        (parent["steps"] if parent else top).append(run)
    for run in top:
        _close(run, busy and run is top[-1])
    return top[::-1]


def _finish_last(run: dict, at: float, state: str) -> None:
    if run["steps"] and run["steps"][-1]["end"] is None:
        run["steps"][-1] |= {"end": at, "state": state}


def _close(run: dict, running: bool) -> None:
    """Give a state to what has no end."""
    if run["end"] is None:
        run["state"] = "running" if running else "interrupted"
        # Nobody knows when it was cut: the last thing written is the best answer.
        run["end"] = time.time() if running else max(
            [run["start"], *(s["end"] or s["start"] for s in run["steps"])])
    for step in run["steps"]:
        _close(step, running and run["state"] == "running" and step is run["steps"][-1])
