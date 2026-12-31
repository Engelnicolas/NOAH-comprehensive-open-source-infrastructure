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
NOAH — post-bootstrap deployment verification.

`flux bootstrap` only *kicks off* reconciliation; cert-manager, external-dns,
Authentik, Headlamp, etc. become Ready over the following minutes. This module
polls the Flux Kustomizations + HelmReleases until they all report Ready (or a
timeout elapses) and prints a clear per-component verdict, so an operator knows
whether the cluster actually finished deploying.

Reused by `noah cluster verify` and by the tail of `noah cluster bootstrap`.
"""
from __future__ import annotations

import json
import shutil
import socket
import ssl
import subprocess
import time
from datetime import datetime
from pathlib import Path

import click  # type: ignore

from Scripts.utils.unattended import emit

# Fully-qualified resource names so we don't collide with any same-short-name CRD.
KUSTOMIZATION_RESOURCE = "kustomizations.kustomize.toolkit.fluxcd.io"
HELMRELEASE_RESOURCE = "helmreleases.helm.toolkit.fluxcd.io"

# Service subdomains exposed via Ingress; probed for end-to-end reachability.
_SERVICE_SUBDOMAINS = ("auth", "headlamp", "cilium")
#: Probed only when the application is enabled.
_OPTIONAL_SUBDOMAINS = {"nextcloud": "nextcloud", "stalwart": "mail", "jitsi": "meet"}

_RULE = "─" * 60

# (relative/name, ready, message)
Row = tuple[str, bool, str]


# ---------------------------------------------------------------------------
# Host firewall (docs/DESIGN.md F2, F13)
# ---------------------------------------------------------------------------

# Numeric identity of the local node in Cilium (reserved:host).
HOST_IDENTITY = "1"

#: HelmRelease present only when CrowdSec is enabled (DESIGN.md W).
CROWDSEC = "crowdsec/crowdsec"


def _cilium_agents() -> list[tuple[str, str]]:
    """(pod, node) for every Cilium agent."""
    r = subprocess.run(
        ["kubectl", "-n", "kube-system", "get", "pods", "-l", "k8s-app=cilium",
         "-o", "jsonpath={range .items[*]}{.metadata.name} {.spec.nodeName}{\"\\n\"}{end}"],
        capture_output=True, text=True, check=False,
    )
    if r.returncode != 0:
        return []
    return [tuple(line.split()) for line in r.stdout.splitlines() if len(line.split()) == 2]


def _agent_exec(pod: str, *cmd: str) -> tuple[int, str]:
    try:
        r = subprocess.run(
            ["kubectl", "-n", "kube-system", "exec", pod, "-c", "cilium-agent", "--", *cmd],
            capture_output=True, text=True, timeout=60, check=False,
        )
        return r.returncode, r.stdout
    except subprocess.TimeoutExpired:
        return 124, ""


def parse_host_firewall(status_text: str) -> tuple[bool, str]:
    """F2: `Host firewall: Enabled [ens5]` is the only acceptable state. An
    empty device list means auto-detection found nothing to filter."""
    for line in status_text.splitlines():
        if line.strip().startswith("Host firewall:"):
            value = line.split(":", 1)[1].strip()
            devices = value[value.find("[") + 1:value.find("]")] if "[" in value else ""
            return value.startswith("Enabled") and bool(devices.strip()), value
    return False, "no `Host firewall` line in cilium-dbg status"


def summarise_host_drops(observe_jsonl: str) -> tuple[int, list[str]]:
    """F13: count the flows dropped towards the node and name the three most
    frequent (source, destination port) pairs."""
    pairs: dict[str, int] = {}
    total = 0
    for line in observe_jsonl.splitlines():
        try:
            flow = json.loads(line).get("flow", {})
        except json.JSONDecodeError:
            continue
        if not flow:
            continue
        total += 1
        source = flow.get("IP", {}).get("source", "?")
        l4 = flow.get("l4", {})
        proto = next(iter(l4), "")
        port = l4.get(proto, {}).get("destination_port", "")
        key = f"{source} → {proto.lower()}/{port}" if proto else source
        pairs[key] = pairs.get(key, 0) + 1
    top = sorted(pairs.items(), key=lambda kv: -kv[1])[:3]
    return total, [f"{key} ×{count}" for key, count in top]


def host_firewall_rows() -> tuple[list[Row], list[str]]:
    """One row per node (F2: enabled on a device) and drop notes (F13)."""
    rows: list[Row] = []
    notes: list[str] = []
    for pod, node in _cilium_agents():
        rc, out = _agent_exec(pod, "cilium-dbg", "status")
        ok, detail = parse_host_firewall(out) if rc == 0 else (False, "cilium-dbg status failed")
        rows.append((node, ok, detail))
        rc, out = _agent_exec(pod, "hubble", "observe", "--verdict", "DROPPED",
                              "--to-identity", HOST_IDENTITY, "--since", "1h", "-o", "json")
        if rc != 0:
            notes.append(f"{node}: drops not readable from the agent (hubble CLI, QH12)")
            continue
        total, top = summarise_host_drops(out)
        if total:
            notes.append(f"{node}: {total} flow(s) to the node dropped in the last hour — "
                         + "; ".join(top))
    return rows, notes


def _cscli(workload: str, *cmd: str):
    """JSON printed by cscli in a CrowdSec workload, None if it cannot be read."""
    try:
        r = subprocess.run(["kubectl", "-n", "crowdsec", "exec", workload, "--",
                            "cscli", *cmd, "-o", "json"],
                           capture_output=True, text=True, timeout=60, check=False)
        return json.loads(r.stdout) if r.returncode == 0 else None
    except (subprocess.TimeoutExpired, json.JSONDecodeError):
        return None


def crowdsec_rows() -> list[Row]:
    """DESIGN.md W: CrowdSec fails open, so nothing else shows that it is blind.
    Traefik must have fetched the decisions within two minutes, and the agent
    must have rules (downloaded when it starts), and so must the WAF."""
    pulls = [b["last_pull"] for b in _cscli("deploy/crowdsec-lapi", "bouncers", "list") or []
             if b.get("last_pull")]
    # Cut at the second: Go prints nanoseconds.
    age = min((time.time() - datetime.fromisoformat(p[:19] + "+00:00").timestamp()
               for p in pulls), default=None)
    rules = len((_cscli("ds/crowdsec-agent", "scenarios", "list") or {}).get("scenarios") or [])
    waf = len((_cscli("deploy/crowdsec-appsec", "appsec-rules", "list") or {}).get("appsec-rules") or [])
    return [
        ("Traefik plugin", age is not None and age < 120,
         "never synchronised" if age is None else f"synchronised {age:.0f}s ago"),
        ("Agent", rules > 0, f"{rules} scenarios loaded"),
        ("WAF", waf > 0, f"{waf} rules loaded"),
    ]


def _print_rows(rows: list[Row]) -> None:
    for name, ok, msg in rows:
        icon = click.style("✔", fg="green") if ok else click.style("✗", fg="red", bold=True)
        click.echo(f"   {icon}  {name}" + click.style(f"  — {msg}", fg="bright_black"))


def print_host_firewall(rows: list[Row], notes: list[str]) -> None:
    click.echo(click.style("\n Host firewall", bold=True))
    if not rows:
        click.echo(click.style("   (no Cilium agent found)", fg="yellow"))
    _print_rows(rows)
    for note in notes:
        # A scan from the Internet produces legitimate drops: warn, never fail.
        click.echo(click.style(f"   ! {note}", fg="yellow"))


def _kubectl_available() -> bool:
    return shutil.which("kubectl") is not None


def _get_json(resource: str) -> tuple[dict | None, str]:
    """`kubectl get <resource> -A -o json`. Returns (parsed, error)."""
    r = subprocess.run(
        ["kubectl", "get", resource, "-A", "-o", "json"],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        return None, r.stderr.strip()
    try:
        return json.loads(r.stdout), ""
    except json.JSONDecodeError as exc:  # pragma: no cover - defensive
        return None, str(exc)


def _ready(item: dict) -> tuple[bool, str]:
    """Read the Flux `Ready` condition of a single resource."""
    for cond in item.get("status", {}).get("conditions", []):
        if cond.get("type") == "Ready":
            return cond.get("status") == "True", cond.get("message", "").strip()
    return False, "no Ready condition yet (reconciling…)"


def _collect(resource: str) -> tuple[list[Row], str]:
    data, err = _get_json(resource)
    if data is None:
        return [], err
    rows: list[Row] = []
    for item in data.get("items", []):
        meta = item.get("metadata", {})
        name = f"{meta.get('namespace', '')}/{meta.get('name', '')}"
        ok, msg = _ready(item)
        rows.append((name, ok, msg))
    return rows, ""


def _all_ready(ks_rows: list[Row], hr_rows: list[Row]) -> bool:
    # Require at least one of each so we don't declare success before the CRDs
    # have produced any objects.
    return (
        bool(ks_rows) and bool(hr_rows)
        and all(ok for _, ok, _ in ks_rows)
        and all(ok for _, ok, _ in hr_rows)
    )


def _node_internal_ips() -> list[str]:
    """Node InternalIPs via kubectl — the DNS-independent connect targets for the
    URL probe. Traefik binds the node's :443 (hostPort), so these reach the same
    ingress as the public hostname, yet unlike the public address they're
    reachable from the node itself (behind 1:1 NAT or a router there is no
    hairpin to the host's own public address)."""
    data, _ = _get_json("nodes")
    if not data:
        return []
    ips: list[str] = []
    for item in data.get("items", []):
        for addr in item.get("status", {}).get("addresses", []):
            if addr.get("type") == "InternalIP" and addr.get("address"):
                ips.append(addr["address"])
    return ips


def _status_code(status_line: str) -> int | None:
    """Parse the numeric status from an HTTP status line (`HTTP/1.1 200 OK`)."""
    parts = status_line.split()
    if len(parts) >= 2 and parts[0].startswith("HTTP/"):
        try:
            return int(parts[1])
        except ValueError:
            return None
    return None


def _probe_host(host: str, connect_ips: list[str], timeout: int) -> tuple[bool, str]:
    """Probe https://host without DNS: connect to each candidate node-local IP in
    turn, always presenting `host` for SNI + the HTTP Host header so TLS validates
    against the service's Let's Encrypt cert and Traefik routes by vhost. Returns
    (reachable, detail).

    Any HTTP status (200/302/401/…) means the ingress + app are serving → reachable;
    only connection/TLS failures count as a miss. TLS is verified (default context),
    so a not-yet-issued cert surfaces as unreachable until issuance completes."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    last = "no node-local address to probe"
    for ip in connect_ips:
        try:
            with socket.create_connection((ip, 443), timeout=timeout) as raw, \
                    ctx.wrap_socket(raw, server_hostname=host) as tls:
                tls.settimeout(timeout)
                tls.sendall(
                    f"GET / HTTP/1.1\r\nHost: {host}\r\n"
                    "User-Agent: noah-verify\r\nConnection: close\r\n\r\n".encode()
                )
                buf = b""
                while b"\r\n" not in buf and len(buf) < 256:
                    chunk = tls.recv(256 - len(buf))
                    if not chunk:
                        break
                    buf += chunk
            status_line = buf.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        except ssl.SSLError as exc:
            # The server completed the TCP connect but the TLS cert isn't valid
            # yet (e.g. Let's Encrypt issuance pending). Every node-local target
            # serves the same cert, so stop here rather than retry.
            return False, str(exc) or exc.__class__.__name__
        except OSError as exc:
            # Connection refused/timeout on this candidate — try the next one.
            last = str(exc) or exc.__class__.__name__
            continue
        code = _status_code(status_line)
        if code is not None:
            return True, f"HTTP {code} (via {ip})"
        last = f"unexpected response {status_line!r}"
    return False, last


def _check_urls(domain: str, timeout: int = 10) -> list[Row]:
    """Probe each service URL once; returns one (url, reachable, detail) Row each.

    DNS-independent: connects to node-local addresses (the node's InternalIP, then
    loopback) rather than resolving the public hostname. Behind 1:1 NAT (AWS) or a
    router the public address isn't reachable from the node (no hairpin) and public
    DNS may not resolve on the node yet — both would surface as a false 'timed out'.
    SNI/Host stays the service host so TLS still validates against the LE cert."""
    connect_ips = _node_internal_ips()
    connect_ips.append("127.0.0.1")
    rows: list[Row] = []
    from Scripts.gitops.gitops_init import app_enabled
    gitops_dir = Path(__file__).resolve().parents[2] / "gitops"
    subdomains = _SERVICE_SUBDOMAINS + tuple(
        sub for app, sub in _OPTIONAL_SUBDOMAINS.items() if app_enabled(gitops_dir, app))
    for sub in subdomains:
        host = f"{sub}.{domain}"
        candidates = list(connect_ips)
        # Run from an operator workstation, the node-local addresses above are
        # unreachable; the published name is then the only way in.
        try:
            candidates.append(socket.gethostbyname(host))
        except OSError:
            pass
        ok, detail = _probe_host(host, candidates, timeout)
        rows.append((f"https://{host}", ok, detail))
    return rows


def _all_urls_ok(url_rows: list[Row] | None) -> bool:
    return bool(url_rows) and all(ok for _, ok, _ in url_rows)


def _print_node_side_help() -> None:
    click.echo("  Check status directly on the cluster node:")
    click.echo("    export KUBECONFIG=/etc/rancher/k3s/k3s.yaml")
    click.echo("    flux get all --all-namespaces")


def _print_admin_credentials(domain: str | None) -> None:
    """Print the Authentik admin login provisioned during bootstrap (user
    `akadmin`). Best-effort: the password lives in the SOPS-encrypted canonical
    store, so this prints a hint instead when it can't be read (e.g. no Age key
    on this machine)."""
    try:
        from Scripts.core_helm.authentik_credentials import get_authentik_credentials
        creds, err = get_authentik_credentials(domain=domain)
    except Exception as exc:  # pragma: no cover - defensive
        creds, err = None, str(exc)

    click.echo(click.style("\n Authentik admin login:", bold=True))
    if creds:
        click.echo(f"   Username : {creds['admin_username']}")
        click.echo(f"   Password : {creds['admin_password']}")
        click.echo(click.style(
            "   (From the canonical secrets store — also via `noah password show-password`.)",
            fg="bright_black"))
    else:
        click.echo(click.style(f"   Could not read admin credentials ({err}).", fg="yellow"))
        click.echo("   Retrieve them with: noah password show-password")


def _print_summary(ks_rows: list[Row], hr_rows: list[Row], success: bool,
                   url_rows: list[Row] | None, domain: str | None) -> None:
    click.echo("\n" + _RULE)
    if success:
        msg = " ✅ Cluster deployed — components Ready" + (
            " and URLs reachable" if url_rows is not None else ""
        )
        click.echo(click.style(msg, fg="green", bold=True))
    else:
        click.echo(click.style(" ❌ Cluster NOT fully converged within the timeout", fg="red", bold=True))
    click.echo(_RULE)

    def _emit(title: str, rows: list[Row], show_detail_when_ok: bool = False) -> None:
        click.echo(click.style(f"\n {title}", bold=True))
        if not rows:
            click.echo(click.style("   (none found yet)", fg="yellow"))
            return
        for name, ok, msg in sorted(rows):
            icon = click.style("✔", fg="green") if ok else click.style("✗", fg="red", bold=True)
            line = f"   {icon}  {name}"
            if msg and (not ok or show_detail_when_ok):
                line += click.style(f"  — {msg}", fg="bright_black")
            click.echo(line)

    _emit("Kustomizations", ks_rows)
    _emit("HelmReleases", hr_rows)
    if url_rows is not None:
        _emit("Access URLs", url_rows, show_detail_when_ok=True)

    if not success:
        click.echo(click.style("\n Investigate with:", bold=True))
        click.echo("   noah flux status")
        click.echo("   flux get all --all-namespaces")
        click.echo("   flux logs --level=error --all-namespaces")
        click.echo("   noah cluster verify        # re-check after it has had more time")
        if _all_ready(ks_rows, hr_rows) and not _all_urls_ok(url_rows):
            click.echo(click.style(
                "   (Flux converged but some URLs aren't serving yet — the ingress "
                "controller or Let's Encrypt TLS issuance can take a few minutes.)", fg="bright_black"))


def verify_deployment(domain: str | None = None, timeout: int = 600,
                      poll_interval: int = 10, url_timeout: int = 300) -> bool:
    """Verify a deployment in two phases and return True only if both pass:

    1. Poll until all Flux Kustomizations + HelmReleases are Ready (or `timeout`
       seconds elapse).
    2. Once Flux has converged and a `domain` is known, poll the service URLs over
       HTTPS until they all respond (or `url_timeout` seconds elapse) — this
       confirms the ingress serves each vhost and TLS is issued. The probe is
       DNS-independent: it connects to node-local addresses (see `_check_urls`),
       not the public hostname, so it works when run on the node itself. Skipped
       when no domain is provided, preserving the Flux-only verdict.

    Prints live progress and a final verdict.
    """
    # Import here to avoid a heavy import at module load and to reuse the same
    # kubeconfig resolution as `noah flux ...`.
    from Scripts.cluster_create.flux_utils import _require_kubeconfig

    if not _kubectl_available():
        click.echo(click.style("⚠️  kubectl not found on this machine — cannot verify from here.", fg="yellow"))
        _print_node_side_help()
        return False

    try:
        _require_kubeconfig()  # sets KUBECONFIG in env or raises
    except click.ClickException as exc:
        click.echo(click.style(f"⚠️  {exc.message}", fg="yellow"))
        _print_node_side_help()
        return False

    click.echo("\n" + _RULE)
    click.echo(click.style(" Verifying deployment (waiting for Flux to converge)", bold=True))
    click.echo(_RULE)
    click.echo(click.style(f"  timeout={timeout}s  poll={poll_interval}s\n", fg="bright_black"))

    deadline = time.monotonic() + timeout
    ks_rows: list[Row] = []
    hr_rows: list[Row] = []
    while True:
        ks_rows, _ = _collect(KUSTOMIZATION_RESOURCE)
        hr_rows, _ = _collect(HELMRELEASE_RESOURCE)

        ks_ready = sum(1 for _, ok, _ in ks_rows if ok)
        hr_ready = sum(1 for _, ok, _ in hr_rows if ok)
        remaining = int(deadline - time.monotonic())
        click.echo(
            f"  Kustomizations {ks_ready}/{len(ks_rows)} ready · "
            f"HelmReleases {hr_ready}/{len(hr_rows)} ready · "
            f"{max(remaining, 0)}s left"
        )
        emit("waiting", ready=ks_ready + hr_ready, total=len(ks_rows) + len(hr_rows),
             pending=[name for name, ready, _ in (*ks_rows, *hr_rows) if not ready])

        if _all_ready(ks_rows, hr_rows):
            break
        if remaining <= 0:
            break
        time.sleep(min(poll_interval, max(remaining, 1)))

    flux_ok = _all_ready(ks_rows, hr_rows)

    # Phase 2: confirm the URLs actually serve (ingress routes the vhost and TLS
    # is issued), probing node-local addresses so it works on the node itself.
    # Only meaningful once Flux has converged and a domain is known; otherwise
    # url_rows stays None and the verdict is Flux-only.
    url_rows: list[Row] | None = None
    if flux_ok and domain:
        click.echo(click.style(
            f"\n Flux converged — checking URL reachability (timeout={url_timeout}s)", bold=True))
        url_deadline = time.monotonic() + url_timeout
        while True:
            url_rows = _check_urls(domain)
            ok = sum(1 for _, o, _ in url_rows if o)
            remaining = int(url_deadline - time.monotonic())
            click.echo(f"  URLs {ok}/{len(url_rows)} reachable · {max(remaining, 0)}s left")
            if _all_urls_ok(url_rows):
                break
            if remaining <= 0:
                break
            time.sleep(min(poll_interval, max(remaining, 1)))

    # F2: once Flux has converged, every agent must report the host firewall
    # enabled on a device. F13: drops towards the node are reported, not fatal.
    fw_rows: list[Row] = []
    fw_notes: list[str] = []
    if flux_ok:
        fw_rows, fw_notes = host_firewall_rows()
    cs_rows = crowdsec_rows() if flux_ok and CROWDSEC in [name for name, _, _ in hr_rows] else []

    success = (flux_ok and (url_rows is None or _all_urls_ok(url_rows))
               and bool(fw_rows) and all(ok for _, ok, _ in (*fw_rows, *cs_rows)))
    emit("results", urls=[{"url": url, "ok": ok, "detail": detail} for url, ok, detail in url_rows or []])
    _print_summary(ks_rows, hr_rows, success, url_rows, domain)
    if flux_ok:
        print_host_firewall(fw_rows, fw_notes)
    if cs_rows:
        click.echo(click.style("\n CrowdSec", bold=True))
        _print_rows(cs_rows)
    # Surface the admin login only once the deployment fully succeeded (URLs
    # validated), so the operator can sign in immediately.
    if success and domain:
        _print_admin_credentials(domain)
    return success
