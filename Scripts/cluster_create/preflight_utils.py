"""`noah cluster preflight`: check the host contract before any bootstrap.

hebergement-ovh-baremetal.md §4 (the contract) and §6 (this command). Outside
AWS no NOAH code creates the machine, so nothing guarantees its system, its
memory, its ports or its addressing. A bootstrap that fails half-way costs more
than a refusal at the start.

One SSH round trip runs a read-only script (`_COLLECT_SCRIPT`) that prints
sections; every check is then a pure function of those sections, which is
what the tests exercise (T6, T7). Nothing here modifies the host.
"""

from __future__ import annotations

import ipaddress
import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

import click
import yaml

from Scripts.utils.unattended import state_dir

OK, FAIL, WARN, UNKNOWN, INFO = "ok", "fail", "warn", "unknown", "info"

# K3s's default Service range. NOAH never sets --service-cidr, so this is the
# value in force; the pod range, by contrast, is read from the HelmRelease.
K3S_SERVICE_CIDR = "10.43.0.0/16"

CILIUM_HELMRELEASE = Path("gitops/infrastructure/cilium/helmrelease.yaml")

# C3. Usable memory sits a little under the nominal size (firmware, kernel):
# a 16 GB machine reports about 15.6 GiB, hence the 10 % margin.
MIN_CORES, REC_CORES = 4, 8
MIN_MEM_GIB, REC_MEM_GIB = 16, 32
MEM_MARGIN = 0.9
# C4. Advisory only, see check_disk.
MIN_DISK_GB = 250

EGRESS_TARGETS = [
    ("github.com", 22),
    ("acme-v02.api.letsencrypt.org", 443),
    ("api.cloudflare.com", 443),
]
SMTP_PROBE = ("gmail-smtp-in.l.google.com", 25)

# C12. A machine just created answers SSH before its clock is synchronised.
CLOCK_WAIT_SECONDS = 90


@dataclass
class Check:
    requirement: str      # C1..C12, or "—" for advisory rows
    label: str
    status: str           # ok | fail | warn | unknown | info
    detail: str
    blocking: bool

    @property
    def blocks(self) -> bool:
        """A blocking requirement fails the verdict when it is not met, AND
        when it cannot be verified: a preflight that says yes to what it could
        not see would be the one that says yes to everything."""
        return self.blocking and self.status in (FAIL, UNKNOWN)


# ---------------------------------------------------------------------------
# Collection (the only part that touches the network)
# ---------------------------------------------------------------------------

def _collect_script(node_ip: str | None, with_stalwart: bool) -> str:
    def probe(host: str, port: int) -> str:
        # IPv4 only: Cilium drops the IPv6 of the host, and each attempt costs a second.
        return (f"if timeout 5 bash -c 'read -r a _ < <(getent ahostsv4 {host}); </dev/tcp/$a/{port}' 2>/dev/null; "
                f"then echo '{host}:{port} open'; else echo '{host}:{port} closed'; fi")

    lines = [
        "set +e",
        "echo '### os'; cat /etc/os-release",
        "echo '### arch'; uname -m",
        "echo '### kernel'; uname -r",
        "echo '### cores'; nproc",
        "echo '### meminfo'; grep -E '^MemTotal:' /proc/meminfo",
        "echo '### rootfs'; df -B1 --output=size / | tail -1",
        "echo '### rootrota'; lsblk -ndo ROTA -s \"$(findmnt -no SOURCE /)\" 2>/dev/null",
        "echo '### sudo'; if sudo -n true 2>/dev/null; then echo yes; else echo no; fi",
        "echo '### addrs'; ip -4 -o addr show scope global | awk '{print $2, $4}'",
        "echo '### routes'; ip -4 route show | grep -v '^default'",
        "echo '### listen'; ss -Hltn | awk '{print $4}'",
        ("echo '### k3s'; { command -v k3s; systemctl is-active k3s k3s-agent 2>/dev/null"
         " | grep -x active; } | head -3"),
        ("echo '### docker'; { command -v docker; command -v dockerd;"
         " test -S /var/run/docker.sock && echo /var/run/docker.sock; } | head -3"),
        "echo '### machine'; cat /etc/machine-id",
        "ntp() { timedatectl show -p NTPSynchronized --value 2>/dev/null; }",
        (f"for _ in $(seq {CLOCK_WAIT_SECONDS // 3}); do [ \"$(ntp)\" = no ] || break; sleep 3; done;"
         " echo '### ntp'; ntp"),
        # ufw.service is active on a stock Ubuntu even when ufw filters nothing:
        # only ENABLED=yes means it does.
        ("echo '### firewall'; grep -qsi '^ENABLED=yes' /etc/ufw/ufw.conf && echo ufw;"
         " systemctl is-active --quiet firewalld && echo firewalld;"
         " sudo -n nft list tables 2>/dev/null"),
        ("echo '### vendor'; cat /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name"
         " 2>/dev/null"),
        "echo '### egress'",
        *[probe(h, p) for h, p in EGRESS_TARGETS],
    ]
    if with_stalwart:
        lines += ["echo '### smtp'", probe(*SMTP_PROBE)]
    if node_ip:
        lines += ["echo '### hairpin'", probe(node_ip, 22)]
    return "\n".join(lines) + "\n"


def parse_sections(output: str) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    current = None
    for raw in output.splitlines():
        line = raw.rstrip()
        if line.startswith("### "):
            current = line[4:].strip()
            sections[current] = []
        elif current is not None and line.strip():
            sections[current].append(line.strip())
    return sections


def collect(node: str, ssh_user: str, ssh_key: str | None,
            node_ip: str | None, with_stalwart: bool) -> dict[str, list[str]]:
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
           "-o", "StrictHostKeyChecking=accept-new"]
    if ssh_key:
        cmd += ["-i", ssh_key]
    cmd += [f"{ssh_user}@{node}", "bash", "-s"]
    result = subprocess.run(cmd, input=_collect_script(node_ip, with_stalwart),
                            capture_output=True, text=True, timeout=180, check=False)
    if result.returncode == 255:
        raise click.ClickException(
            f"SSH to {ssh_user}@{node} failed: {result.stderr.strip() or 'no output'}. "
            "The host contract requires key-based SSH (C5)."
        )
    return parse_sections(result.stdout)


# ---------------------------------------------------------------------------
# Machines NOAH started to install (H13)
# ---------------------------------------------------------------------------

def _started_file(project_root: Path) -> Path:
    return project_root / ".noah" / "started-machines.json"


def started_machines(project_root: Path) -> list[str]:
    path = _started_file(project_root)
    return json.loads(path.read_text()) if path.exists() else []


def remember_started(project_root: Path, machine: str) -> None:
    known = started_machines(project_root)
    if machine not in known:
        state_dir(project_root)
        _started_file(project_root).write_text(json.dumps([*known, machine]))


# ---------------------------------------------------------------------------
# Checks — pure functions of the collected sections
# ---------------------------------------------------------------------------

def _first(sections: dict, key: str) -> str | None:
    values = sections.get(key) or []
    return values[0] if values else None


def check_os(s: dict) -> Check:
    release = dict(line.split("=", 1) for line in s.get("os", []) if "=" in line)
    distro = release.get("ID", "").strip('"')
    version = release.get("VERSION_ID", "").strip('"')
    arch = _first(s, "arch")
    if not distro or not arch:
        return Check("C1", "System", UNKNOWN, "os-release or uname unreadable", True)
    seen = f"{distro} {version} {arch}"
    if distro == "ubuntu" and version == "26.04" and arch == "x86_64":
        return Check("C1", "System", OK, seen, True)
    return Check("C1", "System", FAIL, f"{seen}; required: ubuntu 26.04 x86_64", True)


def check_kernel(s: dict) -> Check:
    release = _first(s, "kernel")
    match = re.match(r"(\d+)\.(\d+)", release or "")
    if not match:
        return Check("C2", "Kernel", UNKNOWN, release or "uname -r unreadable", True)
    version = (int(match.group(1)), int(match.group(2)))
    if version >= (5, 10):
        return Check("C2", "Kernel", OK, release, True)
    return Check("C2", "Kernel", FAIL, f"{release}; Cilium eBPF needs 5.10 or later", True)


def check_resources(s: dict) -> Check:
    try:
        cores = int(_first(s, "cores") or "")
        mem_kib = int((_first(s, "meminfo") or "").split()[1])
    except (ValueError, IndexError):
        return Check("C3", "Resources", UNKNOWN, "nproc or MemTotal unreadable", True)
    mem_gib = mem_kib / 1024 / 1024
    seen = f"{cores} cores, {mem_gib:.1f} GiB"
    if cores < MIN_CORES or mem_gib < MIN_MEM_GIB * MEM_MARGIN:
        return Check("C3", "Resources", FAIL,
                     f"{seen}; minimum {MIN_CORES} cores and {MIN_MEM_GIB} GB", True)
    if cores < REC_CORES or mem_gib < REC_MEM_GIB * MEM_MARGIN:
        return Check("C3", "Resources", WARN,
                     f"{seen}; {REC_CORES} cores and {REC_MEM_GIB} GB recommended", True)
    return Check("C3", "Resources", OK, seen, True)


def check_disk(s: dict) -> Check:
    """C4, advisory. Two departures from §6, both deliberate: the cloud
    targets have a 200 GB disk, so a blocking 250 GB floor would refuse them; and virtual disks
    (virtio, most cloud instances) commonly report rotational=1 whatever the
    medium, so the type cannot be trusted enough to block."""
    try:
        size_gb = int(_first(s, "rootfs") or "") / 1e9
    except ValueError:
        return Check("C4", "Root disk", UNKNOWN, "df unreadable", False)
    rota = s.get("rootrota") or []
    notes = []
    if size_gb < MIN_DISK_GB:
        notes.append(f"under the {MIN_DISK_GB} GB recommended")
    if "1" in rota:
        notes.append("reported rotational (unreliable on virtual disks)")
    detail = f"{size_gb:.0f} GB" + (f"; {', '.join(notes)}" if notes else "")
    return Check("C4", "Root disk", WARN if notes else OK, detail, False)


def check_sudo(s: dict) -> Check:
    value = _first(s, "sudo")
    if value == "yes":
        return Check("C5", "Passwordless sudo", OK, "sudo -n true", True)
    if value == "no":
        return Check("C5", "Passwordless sudo", FAIL,
                     "sudo asks for a password; Ansible runs with become", True)
    return Check("C5", "Passwordless sudo", UNKNOWN, "not reported", True)


def _host_addresses(s: dict) -> list[ipaddress.IPv4Interface]:
    result = []
    for line in s.get("addrs", []):
        parts = line.split()
        if len(parts) == 2:
            try:
                result.append(ipaddress.IPv4Interface(parts[1]))
            except ValueError:
                continue
    return result


def check_topology(s: dict, node_ip: str | None) -> Check:
    if not node_ip:
        return Check("C6", "Public address", UNKNOWN,
                     "no --node-ip: topology not determined; it must be fixed (H5)", False)
    addresses = {str(a.ip) for a in _host_addresses(s)}
    if node_ip in addresses:
        return Check("C6", "Public address", INFO,
                     f"{node_ip} is on an interface: topology A. It must be fixed (H5)", False)
    return Check("C6", "Public address", INFO,
                 f"{node_ip} is not on any interface ({', '.join(sorted(addresses)) or 'none'}): "
                 "topology B (1:1 NAT) or C (port forwarding). It must be fixed (H5)", False)


def check_initial_state(s: dict, resumed: bool = False) -> Check:
    """C11. `resumed`: NOAH started this machine, so its K3s is ours (H13)."""
    if "listen" not in s:
        return Check("C11", "Initial state", UNKNOWN, "ss output missing", True)
    busy = sorted({port for addr in s["listen"]
                   for port in ("80", "443", "6443") if addr.rsplit(":", 1)[-1] == port},
                  key=int)
    if resumed:
        busy = [port for port in busy if port != "6443"]
    problems = []
    if busy:
        problems.append(f"port {', '.join(busy)} already listening")
    if s.get("k3s") and not resumed:
        problems.append("K3s already installed")
    if s.get("docker"):
        problems.append("Docker present")
    if problems:
        return Check("C11", "Initial state", FAIL,
                     "; ".join(problems) + " (--skip-preflight to re-bootstrap on purpose)", True)
    if resumed and s.get("k3s"):
        return Check("C11", "Initial state", OK, "K3s installed by an earlier run of NOAH: resumed", True)
    return Check("C11", "Initial state", OK, "80, 443, 6443 free; no K3s, no Docker", True)


def _probes(s: dict, key: str) -> dict[str, bool]:
    result = {}
    for line in s.get(key, []):
        target, _, state = line.rpartition(" ")
        result[target] = state == "open"
    return result


def check_egress(s: dict) -> Check:
    probes = _probes(s, "egress")
    expected = [f"{h}:{p}" for h, p in EGRESS_TARGETS]
    if not all(t in probes for t in expected):
        return Check("C9", "Egress", UNKNOWN, "probes not reported", True)
    closed = [t for t in expected if not probes[t]]
    if closed:
        return Check("C9", "Egress", FAIL, f"unreachable: {', '.join(closed)}", True)
    return Check("C9", "Egress", OK, ", ".join(expected), True)


def check_smtp(s: dict) -> Check:
    target = f"{SMTP_PROBE[0]}:{SMTP_PROBE[1]}"
    state = _probes(s, "smtp").get(target)
    if state is None:
        return Check("C9", "Outbound TCP 25", UNKNOWN, "probe not reported", False)
    if state:
        return Check("C9", "Outbound TCP 25", OK, target, False)
    return Check("C9", "Outbound TCP 25", WARN,
                 f"{target} blocked: Stalwart will receive but not send", False)


def pod_cidr(project_root: Path) -> str:
    """The pod range as the Cilium HelmRelease sets it (T7: read, not copied)."""
    doc = yaml.safe_load((project_root / CILIUM_HELMRELEASE).read_text())
    return doc["spec"]["values"]["ipam"]["operator"]["clusterPoolIPv4PodCIDRList"][0]


def check_addressing(s: dict, project_root: Path, resumed: bool = False) -> Check:
    if "addrs" not in s or "routes" not in s:
        return Check("C10", "Addressing", UNKNOWN, "addresses or routes missing", True)
    if resumed:  # the pod range is there because Cilium is: not a clash
        s = {**s, "addrs": [a for a in s["addrs"] if not a.startswith("cilium_")],
             "routes": [r for r in s["routes"] if " dev cilium_" not in r]}
    reserved = [ipaddress.IPv4Network(pod_cidr(project_root)),
                ipaddress.IPv4Network(K3S_SERVICE_CIDR)]
    networks = [a.network for a in _host_addresses(s)]
    for line in s["routes"]:
        try:
            networks.append(ipaddress.IPv4Network(line.split()[0], strict=False))
        except (ValueError, IndexError):
            continue
    clashes = sorted({f"{n} overlaps {r}" for n in networks for r in reserved if n.overlaps(r)})
    if clashes:
        return Check("C10", "Addressing", FAIL, "; ".join(clashes), True)
    return Check("C10", "Addressing", OK,
                 f"nothing in {reserved[0]} (pods) or {reserved[1]} (Services)", True)


def check_clock(s: dict) -> Check:
    value = _first(s, "ntp")
    if value == "yes":
        return Check("C12", "Clock", OK, "NTP synchronised", True)
    if value == "no":
        return Check("C12", "Clock", FAIL, "not synchronised (TLS, OIDC tokens, etcd)", True)
    return Check("C12", "Clock", UNKNOWN, "timedatectl unavailable", True)


def check_firewall(s: dict) -> Check:
    lines = s.get("firewall", [])
    active = [line for line in lines if line in ("ufw", "firewalld")]
    tables = [line for line in lines
              if line.startswith("table ") and "noah_" not in line]
    found = active + tables
    if found:
        return Check("—", "Existing firewall", WARN,
                     f"{', '.join(found)}: may conflict with host-firewall", False)
    return Check("—", "Existing firewall", OK, "none", False)


def detect_aws(s: dict) -> bool:
    return any("amazon" in line.lower() for line in s.get("vendor", []))


def check_provider(s: dict) -> Check:
    vendor = " / ".join(s.get("vendor", [])) or "unknown"
    if detect_aws(s):
        return Check("—", "Provider", INFO,
                     f"{vendor}: the security group filters, --no-host-firewall is the default",
                     False)
    return Check("—", "Provider", INFO,
                 f"{vendor}: no security group assumed, --host-firewall required (H4)", False)


def check_hairpin(s: dict, node_ip: str | None) -> Check:
    if not node_ip:
        return Check("—", "Reaches its own public address", UNKNOWN, "no --node-ip", False)
    state = _probes(s, "hairpin").get(f"{node_ip}:22")
    if state is None:
        return Check("—", "Reaches its own public address", UNKNOWN, "probe not reported", False)
    return Check("—", "Reaches its own public address", INFO,
                 ("yes" if state else "no") + " (informative: the hairpin workarounds stay, H6)",
                 False)


def run_checks(s: dict, project_root: Path, node_ip: str | None,
               with_stalwart: bool) -> list[Check]:
    resumed = _first(s, "machine") in started_machines(project_root)
    checks = [
        check_os(s), check_kernel(s), check_resources(s), check_disk(s),
        check_sudo(s), check_topology(s, node_ip), check_initial_state(s, resumed),
        check_egress(s),
    ]
    if with_stalwart:
        checks.append(check_smtp(s))
    checks += [
        check_addressing(s, project_root, resumed), check_clock(s), check_firewall(s),
        check_provider(s), check_hairpin(s, node_ip),
        Check("C7", "Inbound ports from the Internet", UNKNOWN,
              "not verifiable before install: nothing listens yet, and this workstation "
              "is not the Internet. `cluster verify` checks it afterwards", False),
    ]
    return checks


_SYMBOL = {OK: "✔", FAIL: "✘", WARN: "!", UNKNOWN: "?", INFO: "·"}


def render(checks: list[Check], node: str) -> str:
    rows = [f"Host contract — {node} (hebergement-ovh-baremetal.md §4)", ""]
    for c in checks:
        flag = " [blocking]" if c.blocks else ""
        rows.append(f"  {_SYMBOL[c.status]} {c.requirement:<4} {c.label:<34} {c.detail}{flag}")
    failed = [c for c in checks if c.blocks]
    rows.append("")
    rows.append(f"✘ {len(failed)} blocking requirement(s) not met." if failed
                else "✔ No blocking requirement failed.")
    return "\n".join(rows)


def run_preflight(*, node: str, ssh_user: str, ssh_key: str | None,
                  node_ip: str | None, with_stalwart: bool,
                  project_root: Path, starting: bool = False) -> tuple[bool, list[Check]]:
    """Collect, check, print. Returns (passed, checks).

    `starting`: an installation follows. A machine that passes is remembered, so
    that a later run resumes what this one leaves half-done (H13).
    """
    sections = collect(node, ssh_user, ssh_key, node_ip, with_stalwart)
    checks = run_checks(sections, project_root, node_ip, with_stalwart)
    click.echo(render(checks, node))
    passed = not any(c.blocks for c in checks)
    machine = _first(sections, "machine")
    if starting and passed and machine:
        remember_started(project_root, machine)
    return passed, checks
