"""Tests of `cluster preflight` (hebergement-ovh-baremetal.md §6, §9 T6-T7).

Every check is a pure function of the sections the SSH script prints, so the
tests feed simulated command output: compliant, non-compliant, unverifiable.
"""

from pathlib import Path

import pytest

from Scripts.cluster_create import preflight_utils as pf

REPO_ROOT = Path(__file__).resolve().parent.parent

COMPLIANT = """\
### os
PRETTY_NAME="Ubuntu 26.04.1 LTS"
ID=ubuntu
VERSION_ID="26.04"
### arch
x86_64
### kernel
7.0.0-15-generic
### cores
8
### meminfo
MemTotal:       32768000 kB
### rootfs
500000000000
### rootrota
0
### sudo
yes
### addrs
ens3 51.38.10.20/32
### routes
51.38.10.1 dev ens3 scope link
### listen
0.0.0.0:22
[::]:22
127.0.0.53%lo:53
### k3s
### docker
### ntp
yes
### firewall
### vendor
OpenStack Foundation
OpenStack Nova
### egress
github.com:22 open
acme-v02.api.letsencrypt.org:443 open
api.cloudflare.com:443 open
### smtp
gmail-smtp-in.l.google.com:25 closed
### hairpin
51.38.10.20:22 open
"""


def sections(text=COMPLIANT, **replace):
    s = pf.parse_sections(text)
    for key, lines in replace.items():
        s[key] = lines
    return s


def statuses(checks):
    return {c.label: c.status for c in checks}


# --- parsing ----------------------------------------------------------------

def test_parse_sections_keeps_empty_sections():
    s = sections()
    assert s["k3s"] == [] and s["docker"] == []
    assert s["arch"] == ["x86_64"]


def test_collect_script_is_read_only():
    script = pf._collect_script("51.38.10.20", with_stalwart=True)
    for verb in ("apt", "rm ", "systemctl stop", "nft -f", "nft add", "iptables -A", "> /etc"):
        assert verb not in script


# --- T6: compliant ----------------------------------------------------------

def test_compliant_host_passes():
    checks = pf.run_checks(sections(), REPO_ROOT, "51.38.10.20", with_stalwart=True)
    assert not [c for c in checks if c.blocks], pf.render(checks, "test")
    result = statuses(checks)
    assert result["System"] == pf.OK
    assert result["Addressing"] == pf.OK
    assert result["Outbound TCP 25"] == pf.WARN          # advisory, never blocking
    assert result["Inbound ports from the Internet"] == pf.UNKNOWN


def test_topology_a_when_address_on_interface():
    check = pf.check_topology(sections(), "51.38.10.20")
    assert "topology A" in check.detail


def test_topology_b_or_c_behind_nat():
    check = pf.check_topology(sections(addrs=["ens5 10.0.1.36/24"]), "15.236.162.82")
    assert "topology B" in check.detail and "C" in check.detail


# --- T6: non-compliant ------------------------------------------------------

@pytest.mark.parametrize("check, replace, expected", [
    (pf.check_os, {"os": ["ID=debian", 'VERSION_ID="12"']}, pf.FAIL),
    (pf.check_os, {"os": ["ID=ubuntu", 'VERSION_ID="24.04"']}, pf.FAIL),
    (pf.check_os, {"arch": ["aarch64"]}, pf.FAIL),
    (pf.check_kernel, {"kernel": ["5.4.0-150-generic"]}, pf.FAIL),
    (pf.check_resources, {"meminfo": ["MemTotal: 8000000 kB"]}, pf.FAIL),
    (pf.check_resources, {"cores": ["2"]}, pf.FAIL),
    (pf.check_resources, {"cores": ["4"], "meminfo": ["MemTotal: 16300000 kB"]}, pf.WARN),
    (pf.check_sudo, {"sudo": ["no"]}, pf.FAIL),
    (pf.check_initial_state, {"listen": ["0.0.0.0:80"]}, pf.FAIL),
    (pf.check_initial_state, {"listen": ["*:6443"]}, pf.FAIL),
    (pf.check_initial_state, {"k3s": ["/usr/local/bin/k3s"]}, pf.FAIL),
    (pf.check_initial_state, {"docker": ["/usr/bin/docker"]}, pf.FAIL),
    (pf.check_egress, {"egress": ["github.com:22 closed",
                                  "acme-v02.api.letsencrypt.org:443 open",
                                  "api.cloudflare.com:443 open"]}, pf.FAIL),
    (pf.check_clock, {"ntp": ["no"]}, pf.FAIL),
    (pf.check_firewall, {"firewall": ["ufw"]}, pf.WARN),
    (pf.check_disk, {"rootfs": ["40000000000"]}, pf.WARN),
])
def test_non_compliant(check, replace, expected):
    assert check(sections(**replace)).status == expected


def test_port_8080_is_not_mistaken_for_80():
    assert pf.check_initial_state(sections(listen=["0.0.0.0:8080"])).status == pf.OK


def test_non_compliant_host_fails_the_verdict():
    checks = pf.run_checks(sections(sudo=["no"]), REPO_ROOT, None, with_stalwart=False)
    assert [c.requirement for c in checks if c.blocks] == ["C5"]


# --- T6: unverifiable -------------------------------------------------------

@pytest.mark.parametrize("check, key", [
    (pf.check_os, "os"), (pf.check_kernel, "kernel"), (pf.check_resources, "cores"),
    (pf.check_sudo, "sudo"), (pf.check_egress, "egress"), (pf.check_clock, "ntp"),
])
def test_missing_output_is_unknown_and_blocks(check, key):
    s = sections()
    del s[key]
    result = check(s)
    assert result.status == pf.UNKNOWN
    assert result.blocks, "a blocking requirement that cannot be verified must not pass"


def test_disk_unknown_does_not_block():
    s = sections()
    del s["rootfs"]
    assert pf.check_disk(s).status == pf.UNKNOWN
    assert not pf.check_disk(s).blocks


def test_aws_is_detected_from_the_vendor():
    assert pf.detect_aws(sections(vendor=["Amazon EC2", "m6a.2xlarge"]))
    assert not pf.detect_aws(sections())


# --- T7: addressing ---------------------------------------------------------

def test_pod_cidr_is_read_from_the_helmrelease():
    assert pf.pod_cidr(REPO_ROOT) == "10.42.0.0/16"


@pytest.mark.parametrize("replace", [
    {"addrs": ["ens3 10.42.7.5/24"]},
    {"routes": ["10.43.0.0/24 dev eth1 scope link"]},
    {"routes": ["10.0.0.0/8 via 192.168.1.1 dev eth0"]},
])
def test_overlap_with_pods_or_services_fails(replace):
    check = pf.check_addressing(sections(**replace), REPO_ROOT)
    assert check.status == pf.FAIL and check.blocks


def test_aws_vpc_does_not_overlap():
    check = pf.check_addressing(sections(addrs=["ens5 10.0.1.36/24"],
                                         routes=["10.0.1.0/24 dev ens5 scope link"]), REPO_ROOT)
    assert check.status == pf.OK


def test_overlap_follows_the_helmrelease_not_a_copy(tmp_path):
    helmrelease = tmp_path / pf.CILIUM_HELMRELEASE
    helmrelease.parent.mkdir(parents=True)
    helmrelease.write_text(
        "spec:\n  values:\n    ipam:\n      operator:\n"
        "        clusterPoolIPv4PodCIDRList: [\"10.99.0.0/16\"]\n")
    check = pf.check_addressing(sections(addrs=["ens3 10.99.1.1/24"]), tmp_path)
    assert check.status == pf.FAIL
    assert "10.99.0.0/16" in check.detail
