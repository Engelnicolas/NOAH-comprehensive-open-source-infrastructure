# SPDX-License-Identifier: AGPL-3.0-or-later
"""`noah flux sync`: one `flux reconcile` per resource, dependencies first."""
import pytest

from Scripts.cluster_create import flux_utils


def _item(name, namespace="flux-system", depends_on=()):
    return {"metadata": {"name": name, "namespace": namespace},
            "spec": {"dependsOn": [{"name": d} for d in depends_on]}}


@pytest.fixture
def sync(monkeypatch):
    def run(failing=()):
        calls = []
        items = {
            "kustomizations.kustomize.toolkit.fluxcd.io": [
                _item("apps", depends_on=["infrastructure"]), _item("infrastructure"),
                _item("flux-system")],
            "helmreleases.helm.toolkit.fluxcd.io": [
                _item("cilium", "kube-system"), _item("traefik", "traefik")],
        }
        monkeypatch.setattr(flux_utils, "_require_flux", lambda: None)
        monkeypatch.setattr(flux_utils, "_require_kubeconfig", lambda: None)
        monkeypatch.setattr(flux_utils, "_list", items.__getitem__)
        monkeypatch.setattr(flux_utils, "_run",
                            lambda cmd: calls.append(cmd) or int(cmd[3] in failing))
        return flux_utils.cmd_sync(), calls
    return run


def test_every_resource_is_named_in_dependency_order(sync):
    rc, calls = sync()
    assert rc == 0
    assert [c[3] for c in calls] == ["flux-system", "infrastructure", "apps", "cilium", "traefik"]
    assert calls[3][4:] == ["-n", "kube-system"]
    assert not any("--all" in c for c in calls)


def test_a_failed_stage_stops_the_stages_but_not_the_releases(sync):
    rc, calls = sync(failing=["infrastructure"])
    assert rc == 1
    assert [c[3] for c in calls] == ["flux-system", "infrastructure", "cilium", "traefik"]


def test_a_failed_release_is_reported(sync):
    rc, calls = sync(failing=["cilium"])
    assert rc == 1
    assert calls[-1][3] == "traefik"
