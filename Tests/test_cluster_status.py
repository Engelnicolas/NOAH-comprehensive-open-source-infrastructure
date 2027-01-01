# SPDX-License-Identifier: AGPL-3.0-or-later
"""`noah cluster status`: the right cluster, and the ports of the node, not of the workstation."""
import json

import click
import pytest

from Scripts.cluster_create import bootstrap_utils, flux_utils


def _pod(name, port, protocol="TCP", host_network=False):
    return {"metadata": {"namespace": "ns", "name": name}, "status": {"phase": "Running"},
            "spec": {"hostNetwork": host_network,
                     "containers": [{"ports": [{"hostPort": port, "protocol": protocol}]}]}}


@pytest.mark.parametrize("server, host", [
    ("https://203.0.113.9:6443", "203.0.113.9"), ("https://127.0.0.1:6443", "127.0.0.1")])
def test_ports_are_probed_on_the_node(monkeypatch, server, host):
    pods = [_pod("web", 443), _pod("media", 10000, protocol="UDP"),
            _pod("cilium", 4244, host_network=True)]
    probed = []
    monkeypatch.setattr(bootstrap_utils, "_tcp_open",
                        lambda *args: probed.append(args) or True)
    report = bootstrap_utils._host_port_report(
        lambda cmd: (0, server if "config" in cmd else json.dumps({"items": pods})))
    assert probed == [(host, 443)]
    assert report == "OK    :443    ns/web"


def test_from_outside_a_filtered_port_is_not_blamed_on_the_pod(monkeypatch):
    monkeypatch.setattr(bootstrap_utils, "_tcp_open", lambda *args: False)
    for server, hint in (("https://203.0.113.9:6443", True), ("https://127.0.0.1:6443", False)):
        report = bootstrap_utils._host_port_report(
            lambda cmd, server=server: (0, server if "config" in cmd
                                        else json.dumps({"items": [_pod("mail", 25)]})))
        assert ("filters them" in report) is hint


def test_without_a_kubeconfig_it_says_so(monkeypatch, tmp_path):
    monkeypatch.delenv("KUBECONFIG", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setitem(flux_utils.NOAH_PATHS, "root_dir", tmp_path)
    with pytest.raises(click.ClickException, match="No kubeconfig found"):
        bootstrap_utils.show_cluster_status_v2()
