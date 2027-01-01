# SPDX-License-Identifier: AGPL-3.0-or-later
"""Long commands started by the web interface, which they outlive (DESIGN.md U6).

A supervisor process, detached from the server, runs the command, hides known
secrets and writes the log. The state of a job is read from its folder, never
from the server's memory:

    .noah/jobs/<id>/job.json      what was started
                    log           output, secrets masked
                    events.jsonl  progress events
                    result.json   exit code, once finished
                    cancelled     present once a stop was asked
                    alive         locked while the supervisor lives
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

from Scripts.installer.steps import write_private
from Scripts.utils.unattended import EVENT_PREFIX, lock_holder, state_dir

JOB_ID = re.compile(r"\d{8}-\d{6}-\d{6}")
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_PRIVATE = re.compile(r"AGE-SECRET-KEY-[0-9A-Z]+")
_PUBLIC_NAMES = {"ssh_public_key", "oidc_client_id", "proxy_client_id", "region", "project_service"}


class Busy(Exception):
    """Another command is running."""


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _values(tree, name: str = "") -> set[str]:
    if isinstance(tree, dict):
        return set().union(*(_values(v, name if k == "value" else k) for k, v in tree.items()
                             if k not in ("version", "rotated_at")), set())
    if name in _PUBLIC_NAMES or not isinstance(tree, str):
        return set()
    # Keys span several lines, and the output is read line by line.
    return {line.strip() for line in tree.splitlines() if len(line.strip()) >= 6}


class Masker:
    """Replaces every known secret. The stores are read again when they change:
    a step may create secrets that a later one prints."""

    def __init__(self, root: Path, environment: dict[str, str]):
        self.root = root
        self.secrets = {v for k, v in environment.items()
                        if re.search(r"TOKEN|SECRET|PASS", k) and len(v) >= 6}
        self.seen: dict[Path, float] = {}

    def refresh(self) -> None:
        from Scripts.garage.admin_store import GarageAdminStore
        from Scripts.security.canonical_store import CanonicalSecretsStore
        for cls, name in ((CanonicalSecretsStore, "canonical-secrets"), (GarageAdminStore, "garage-admin")):
            for suffix in (".enc.yaml", ".yaml"):
                path = self.root / "Secrets" / (name + suffix)
                if path.exists() and self.seen.get(path) != path.stat().st_mtime:
                    self.seen[path] = path.stat().st_mtime
                    self.secrets |= _values(cls(self.root).data.get("services", {}))
        key = self.root / "Age" / "flux-deploy-key"
        if key.exists() and self.seen.get(key) != key.stat().st_mtime:
            self.seen[key] = key.stat().st_mtime
            self.secrets |= _values(key.read_text())

    def mask(self, value):
        if isinstance(value, dict):
            return {k: self.mask(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.mask(v) for v in value]
        if not isinstance(value, str):
            return value
        # Longest first: one secret may contain another.
        for secret in sorted(self.secrets, key=len, reverse=True):
            value = value.replace(secret, "••••••")
        return _PRIVATE.sub("••••••", value)


class Jobs:
    def __init__(self, root: Path):
        self.root = root
        self.folder = root / ".noah" / "jobs"

    def start(self, name: str, command: list[str], secrets: dict[str, str] | None = None) -> str:
        """Start a NOAH command, detached. `secrets` travel in the environment only."""
        holder = lock_holder(self.root)
        running = next((j for j in self.list() if j["state"] == "running"), None)
        if holder or running:
            raise Busy(holder or running["name"])
        state_dir(self.root)
        self.folder.mkdir(mode=0o700, exist_ok=True)
        job_id = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        folder = self.folder / job_id
        folder.mkdir(mode=0o700)
        write_private(folder / "job.json", json.dumps(
            {"id": job_id, "name": name, "command": command, "started": _now()}))
        environment = {**os.environ, **(secrets or {}), "NOAH_EVENTS": "1",
                       "NOAH_NON_INTERACTIVE": "1", "PYTHONUNBUFFERED": "1", "TF_IN_AUTOMATION": "1"}
        # Locked here and inherited, so there is no moment when the job looks dead.
        with (folder / "alive").open("w") as alive:
            fcntl.flock(alive, fcntl.LOCK_EX)
            subprocess.Popen(
                [sys.executable, "-m", "Scripts.installer.jobs", str(folder)],
                cwd=self.root, env=environment, start_new_session=True, pass_fds=(alive.fileno(),),
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return job_id

    def get(self, job_id: str) -> dict | None:
        folder = self.folder / job_id
        if not JOB_ID.fullmatch(job_id) or not (folder / "job.json").exists():
            return None
        job = json.loads((folder / "job.json").read_text())
        if self._alive(folder):
            job["state"] = "running"
        elif (folder / "result.json").exists():
            job |= json.loads((folder / "result.json").read_text())
            job["state"] = ("done" if job["code"] == 0 else
                            "cancelled" if (folder / "cancelled").exists() else "failed")
        else:
            job["state"] = "interrupted"  # the machine stopped, or the process was killed
        return job

    @staticmethod
    def _alive(folder: Path) -> bool:
        with (folder / "alive").open() as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                return True
        return False

    def list(self) -> list[dict]:
        """Newest first."""
        if not self.folder.exists():
            return []
        ids = sorted((p.name for p in self.folder.iterdir()), reverse=True)
        return [job for job in map(self.get, ids) if job]

    def log(self, job_id: str, offset: int = 0) -> tuple[str, int]:
        path = self.folder / job_id / "log"
        if not path.exists():
            return "", 0
        with path.open("rb") as handle:
            handle.seek(offset)
            data = handle.read()
        data = data[:data.rfind(b"\n") + 1]  # whole lines: never half a character
        return data.decode("utf-8", errors="replace"), offset + len(data)

    def events(self, job_id: str) -> list[dict]:
        path = self.folder / job_id / "events.jsonl"
        if not path.exists():
            return []
        text = path.read_text(encoding="utf-8")
        return [json.loads(line) for line in text[:text.rfind("\n") + 1].splitlines()]

    def cancel(self, job_id: str) -> None:
        """Ctrl-C, once. Never harder: a killed OpenTofu forgets machines that are billed.

        Asked through a file: a container numbers processes its own way, and a
        number read from outside could be someone else's.
        """
        folder = self.folder / job_id
        job = self.get(job_id)
        if job and job["state"] == "running" and not (folder / "cancelled").exists():
            (folder / "cancelled").touch(mode=0o600)  # the supervisor sees it


def _private_append(path: Path):
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a", encoding="utf-8")


def _obey_cancel(folder: Path) -> None:
    while not (folder / "cancelled").exists():
        time.sleep(0.3)
    os.killpg(0, signal.SIGINT)


def supervise(root: Path, folder: Path) -> None:
    # A handler, not SIG_IGN: the command would inherit that and miss the Ctrl-C.
    signal.signal(signal.SIGINT, lambda *_: None)
    masker = Masker(root, dict(os.environ))
    command = json.loads((folder / "job.json").read_text())["command"]
    with _private_append(folder / "log") as log, _private_append(folder / "events.jsonl") as events:
        process = subprocess.Popen(command, cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True, errors="replace", bufsize=1)
        threading.Thread(target=_obey_cancel, args=(folder,), daemon=True).start()
        for raw in process.stdout:
            line = _ANSI.sub("", raw)
            try:
                masker.refresh()
            except Exception:  # noqa: BLE001
                # Unreadable for now, so its secrets are unknown: say nothing of this line.
                line = "[line hidden: a secrets store cannot be read]\n"
            if line.startswith(EVENT_PREFIX):
                try:
                    event = json.loads(line[len(EVENT_PREFIX):])
                except ValueError:
                    continue
                events.write(json.dumps(masker.mask({**event, "at": time.time()})) + "\n")
                events.flush()
            else:
                log.write(masker.mask(line))
                log.flush()
        code = process.wait()
    write_private(folder / "result.json", json.dumps({"code": code, "ended": _now()}))


if __name__ == "__main__":
    supervise(Path.cwd(), Path(sys.argv[1]))
