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

"""
NOAH v0.0.9 — `noah flux ...` command implementations.

Thin wrappers over the official flux CLI. They exist so operators
running NOAH from the workdir don't need to remember the longer flux
incantations and so we can layer NOAH-specific defaults (e.g. log
namespace = flux-system) on top.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from graphlib import TopologicalSorter
from pathlib import Path

import click  # type: ignore

from Scripts.utils.paths import NOAH_PATHS


def _require_flux() -> None:
    if shutil.which("flux") is None:
        raise click.ClickException(
            "flux CLI not found in PATH. Run `noah cluster bootstrap` first, "
            "or install flux from https://fluxcd.io/flux/installation/."
        )


def _require_kubeconfig() -> None:
    candidates = [
        os.environ.get("KUBECONFIG"),
        str(Path.home() / ".kube" / "config"),
        str(NOAH_PATHS["root_dir"] / "Kube" / "noah-cluster.yaml"),
    ]
    for path in candidates:
        if path and Path(path).exists():
            os.environ["KUBECONFIG"] = path
            return
    raise click.ClickException(
        "No kubeconfig found. This command must run on a node with cluster access.\n"
        "  On the cluster node:  export KUBECONFIG=/etc/rancher/k3s/k3s.yaml\n"
        "  Or copy the kubeconfig to ~/.kube/config on this machine."
    )


def _run(cmd: list[str]) -> int:
    return subprocess.run(cmd).returncode


def _list(resource: str) -> list[dict]:
    result = subprocess.run(["kubectl", "get", resource, "-A", "-o", "json"],
                            capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise click.ClickException(f"Cannot list the {resource}: {result.stderr.strip()}")
    return json.loads(result.stdout)["items"]


def _kustomization_order() -> list[str]:
    """Dependencies first: one whose dependency is not ready only waits.
    flux-system before all, since it defines the others."""
    graph = {
        item["metadata"]["name"]: {d["name"] for d in item["spec"].get("dependsOn", [])}
        for item in _list("kustomizations.kustomize.toolkit.fluxcd.io")
    }
    for name, dependencies in graph.items():
        if name != "flux-system" and "flux-system" in graph:
            dependencies.add("flux-system")
    return [name for name in TopologicalSorter(graph).static_order() if name in graph]


def cmd_sync() -> int:
    """Force immediate reconciliation of every Kustomization + HelmRelease.
    `flux reconcile` takes one name: it has no --all."""
    _require_flux()
    _require_kubeconfig()
    rc = 0
    click.echo("🔁 Reconciling all Kustomizations …")
    for name in _kustomization_order():
        rc = _run(["flux", "reconcile", "kustomization", name, "--with-source"])
        if rc:  # the next ones depend on it: each would wait for its timeout
            click.echo(f"✗ {name} failed; the Kustomizations after it were not reconciled.")
            break
    click.echo("🔁 Reconciling all HelmReleases …")
    for item in _list("helmreleases.helm.toolkit.fluxcd.io"):
        meta = item["metadata"]
        rc = _run(["flux", "reconcile", "helmrelease", meta["name"],
                   "-n", meta["namespace"]]) or rc
    return rc


def cmd_status() -> int:
    """Show the state of every Flux resource in the cluster."""
    _require_flux()
    _require_kubeconfig()
    click.echo("== GitRepositories ==")
    _run(["flux", "get", "sources", "git", "--all-namespaces"])
    click.echo("\n== HelmRepositories ==")
    _run(["flux", "get", "sources", "helm", "--all-namespaces"])
    click.echo("\n== Kustomizations ==")
    _run(["flux", "get", "kustomizations", "--all-namespaces"])
    click.echo("\n== HelmReleases ==")
    _run(["flux", "get", "helmreleases", "--all-namespaces"])
    return 0


def cmd_logs(follow: bool, tail: int) -> int:
    """Aggregate logs from the Flux controllers in flux-system."""
    _require_flux()
    _require_kubeconfig()
    cmd = ["flux", "logs", "--all-namespaces", f"--tail={tail}"]
    if follow:
        cmd.append("--follow")
    return _run(cmd)
