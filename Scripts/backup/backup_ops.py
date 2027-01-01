# SPDX-License-Identifier: AGPL-3.0-or-later
#
# NOAH - Network Operations & Automation Hub
# Copyright (C) 2026 Nicolas Engel <contact@nicolasengel.fr>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""`noah backup ...`: run, list and restore the backups of an application.

The work is done in the cluster by the CronJobs of gitops/apps-extra/backup/;
this only starts them, and stops the application around a restore.
"""

from __future__ import annotations

import json
import re
import subprocess
import time

import click  # type: ignore

from Scripts.cluster_create.flux_utils import _require_kubeconfig
from Scripts.utils.unattended import emit

#: Everything that writes to the data of an application. Namespace = name.
WORKLOADS = {
    "authentik": ("deployment/authentik-server", "deployment/authentik-worker"),
    "nextcloud": ("deployment/nextcloud",),
    "stalwart": ("statefulset/stalwart",),
}
#: Flux would start the application again in the middle of a restore.
KUSTOMIZATIONS = ("apps", "apps-extra")
#: Replica count before the restore, so that a second attempt still knows it.
REPLICAS_ANNOTATION = "noah/replicas-before-restore"
#: A row of `restic snapshots --compact`: ID, then date.
_SNAPSHOT = re.compile(r"^([0-9a-f]{8})\s+(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)", re.MULTILINE)
#: The chart disables FLUSHALL.
REDIS_CLEAR = ("local c = '0' repeat local r = redis.call('SCAN', c, 'COUNT', 500) c = r[1] "
               "if #r[2] > 0 then redis.call('UNLINK', unpack(r[2])) end until c == '0'")


def _kubectl(*args: str, stdin: str | None = None, check: bool = True) -> str:
    result = subprocess.run(["kubectl", *args], input=stdin, text=True,
                            capture_output=True, check=False)
    if check and result.returncode != 0:
        raise click.ClickException(f"kubectl {' '.join(args[:4])}: {result.stderr.strip()}")
    return result.stdout


def _start(app: str, kind: str, snapshot: str | None = None) -> str:
    """Create a Job from the CronJob `kind`; return its name."""
    name = f"{kind}-manual-{int(time.time())}"
    job = json.loads(_kubectl("-n", app, "create", "job", name, f"--from=cronjob/{kind}",
                              "--dry-run=client", "-o", "json"))
    if snapshot:
        pod = job["spec"]["template"]["spec"]
        for container in pod.get("initContainers", []) + pod["containers"]:
            for variable in container.get("env", []):
                if variable["name"] == "SNAPSHOT":
                    variable["value"] = snapshot
    _kubectl("-n", app, "create", "-f", "-", stdin=json.dumps(job))
    return name


def _wait(app: str, job: str, poll: float = 5) -> bool:
    """Wait for the end of the Job; its own deadline bounds the wait."""
    while True:
        status = json.loads(_kubectl("-n", app, "get", "job", job, "-o", "json")).get("status", {})
        for condition in status.get("conditions", []):
            if condition["status"] == "True" and condition["type"] in ("Complete", "Failed"):
                return condition["type"] == "Complete"
        time.sleep(poll)


def _logs(app: str, job: str) -> str:
    return _kubectl("-n", app, "logs", f"job/{job}", "--all-containers", "--tail=40", check=False)


def _running(app: str, kind: str) -> list[str]:
    jobs = json.loads(_kubectl("-n", app, "get", "jobs", "-o", "json"))["items"]
    return [j["metadata"]["name"] for j in jobs
            if j["metadata"]["name"].startswith(kind) and j.get("status", {}).get("active")]


def run_backup(app: str) -> None:
    _require_kubeconfig()
    # Two runs at once would prune under each other; Forbid covers only the schedule.
    if _running(app, "backup"):
        raise click.ClickException(f"A backup of {app} is already running.")
    job = _start(app, "backup")
    click.echo(f"Backing up {app} (job {job})...")
    ok = _wait(app, job)
    click.echo(_logs(app, job))
    if not ok:
        raise click.ClickException(f"The backup of {app} failed.")
    click.echo(f"✅ {app} backed up")


def list_backups(app: str) -> None:
    _require_kubeconfig()
    jobs = json.loads(_kubectl("-n", app, "get", "jobs", "-o", "json"))["items"]
    done = [j for j in jobs if j["metadata"]["name"].startswith("backup-")
            and j.get("status", {}).get("completionTime")]
    if not done:
        raise click.ClickException(f"No successful backup of {app} in the cluster's history.")
    last = max(done, key=lambda j: j["status"]["completionTime"])
    click.echo(f"Last successful backup of {app}: {last['status']['completionTime']}")
    output = _kubectl("-n", app, "logs", f"job/{last['metadata']['name']}",
                      "-c", "restic", "--tail=40")
    click.echo(output)
    emit("snapshots", items=[{"id": i, "time": t} for i, t in _SNAPSHOT.findall(output)])


def _suspend_flux(suspended: bool) -> None:
    """Under the name of the flux CLI: Flux reverts what `kubectl` sets on the
    objects it manages, and these two are managed by flux-system."""
    for name in KUSTOMIZATIONS:
        _kubectl("-n", "flux-system", "patch", "kustomization.kustomize.toolkit.fluxcd.io", name,
                 "--field-manager=flux", "--type=merge",
                 "-p", json.dumps({"spec": {"suspend": suspended}}))


def _stop(app: str) -> None:
    for workload in WORKLOADS[app]:
        current = json.loads(_kubectl("-n", app, "get", workload, "-o", "json"))
        if current["spec"]["replicas"]:
            _kubectl("-n", app, "annotate", workload, "--overwrite",
                     f"{REPLICAS_ANNOTATION}={current['spec']['replicas']}")
            _kubectl("-n", app, "scale", workload, "--replicas=0")
    for workload in WORKLOADS[app]:
        deadline = time.monotonic() + 300
        while json.loads(_kubectl("-n", app, "get", workload, "-o", "json")
                         ).get("status", {}).get("replicas"):
            if time.monotonic() > deadline:
                raise click.ClickException(f"{workload} did not stop within 5 minutes.")
            time.sleep(3)


def _resume(app: str) -> None:
    for workload in WORKLOADS[app]:
        current = json.loads(_kubectl("-n", app, "get", workload, "-o", "json"))
        replicas = current["metadata"].get("annotations", {}).get(REPLICAS_ANNOTATION, "1")
        _kubectl("-n", app, "scale", workload, f"--replicas={replicas}")
        _kubectl("-n", app, "annotate", workload, f"{REPLICAS_ANNOTATION}-")


def restore(app: str, snapshot: str = "latest") -> None:
    if not re.fullmatch(r"latest|[0-9a-f]{8,64}", snapshot):
        raise click.ClickException(f"{snapshot!r} is not a snapshot ID (see `backup list {app}`).")
    _require_kubeconfig()
    running = _running(app, "backup") + _running(app, "restore")
    if running:
        raise click.ClickException(f"{running[0]} is running: wait for its end first.")
    # Fails here, with nothing stopped, when backups are not enabled.
    _kubectl("-n", app, "get", "cronjob", "restore")

    click.echo(f"Suspending Flux and stopping {app}...")
    _suspend_flux(True)
    # A backup in the middle of a restore would save a half-restored state.
    _kubectl("-n", app, "patch", "cronjob", "backup", "-p", '{"spec":{"suspend":true}}')
    ok, job = False, ""
    try:
        _stop(app)
        job = _start(app, "restore", snapshot)
        click.echo(f"Restoring snapshot {snapshot} (job {job})...")
        ok = _wait(app, job)
        click.echo(_logs(app, job))
    finally:
        if not ok:
            click.echo(
                f"❌ {app} was NOT restored. It is left stopped, with Flux and its backups "
                "suspended, so that nothing writes to half-restored data. Fix the cause and "
                "run the same command again.", err=True)
    if not ok:
        raise click.ClickException(f"Restore failed (job {job or 'not started'}).")

    if app == "nextcloud":
        # Cached rows and file locks of the replaced database.
        _kubectl("-n", app, "exec", "statefulset/nextcloud-redis-master", "--", "sh", "-c",
                 f'REDISCLI_AUTH="$(cat "$REDIS_PASSWORD_FILE")" redis-cli EVAL "{REDIS_CLEAR}" 0')
    _resume(app)
    _kubectl("-n", app, "patch", "cronjob", "backup", "-p", '{"spec":{"suspend":false}}')
    _suspend_flux(False)
    click.echo(f"✅ {app} restored and restarted")
