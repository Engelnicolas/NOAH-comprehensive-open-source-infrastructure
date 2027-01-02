#!/usr/bin/env python3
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
NOAH - Network Operations & Automation Hub
Main CLI for deploying and managing Kubernetes-based information systems
"""

# venv re-exec in _bootstrap_venv(), so it runs under the venv interpreter.

import os
import sys


# Re-exec under the venv interpreter as soon as possible so all subsequent
# imports see the venv's packages.  Skip when:
#   - the venv doesn't exist yet (first run / setup initialize)
#   - we're already running inside it (avoid infinite loop)
def _bootstrap_venv():
    from pathlib import Path
    venv_python = Path(__file__).parent / ".venv" / "bin" / "python3"
    if not venv_python.exists() or os.environ.get("NOAH_CONTAINER"):
        return  # container/noah: the image has the packages, not this .venv
    if os.path.realpath(sys.executable) == os.path.realpath(str(venv_python)):
        # The venv is not activated, so its console scripts (ansible-playbook)
        # are not on PATH for the subprocesses NOAH spawns.
        os.environ["PATH"] = f"{venv_python.parent}{os.pathsep}{os.environ.get('PATH', '')}"
        return
    os.execv(str(venv_python), [str(venv_python)] + sys.argv)

_bootstrap_venv()

import shutil
import subprocess
from pathlib import Path

import click  # type: ignore

from Scripts.security.secure_env_loader import SecureEnvLoader

# Load environment variables from encrypted configuration (best-effort on startup;
# missing file is expected on first run — ensure_security_initialized will create it)
_CONFIG_ENC = Path("Config/config.enc.yaml")
secure_loader = SecureEnvLoader()
if _CONFIG_ENC.exists():
    secure_loader.load_secure_env(_CONFIG_ENC)

# Import CLI utilities
from Scripts.cluster_create.bootstrap_utils import (
    run_add_nodes as cluster_add_nodes,
)
from Scripts.cluster_create.bootstrap_utils import (
    run_bootstrap as cluster_bootstrap,
)
from Scripts.cluster_create.bootstrap_utils import (
    show_cluster_status_v2,
)
from Scripts.cluster_create.flux_utils import (
    cmd_logs as flux_cmd_logs,
)
from Scripts.cluster_create.flux_utils import (
    cmd_status as flux_cmd_status,
)
from Scripts.cluster_create.flux_utils import (
    cmd_sync as flux_cmd_sync,
)
from Scripts.cluster_create.status_utils import show_cluster_status
from Scripts.cluster_destroy.cluster_destroy_utils import destroy_cluster_command
from Scripts.core_helm import (
    get_admin_credentials,
    regenerate_authentik_password,
)
from Scripts.core_helm.cluster_manager import ClusterManager
from Scripts.env_init.doctor_utils import diagnose_noah_environment, print_status
from Scripts.env_init.environment_initializer import (
    initialize_noah_environment,
    update_sops_version,
)
from Scripts.security import ensure_security_initialized, get_security_config
from Scripts.security.canonical_store import InsecureStoreError
from Scripts.security.rotate_cli import register_rotate_command  # type: ignore
from Scripts.security.security_manager import BACKUP_APPS  # type: ignore
from Scripts.security.security_manager import NoahSecurityManager as SecretManager
from Scripts.utils.config_loader import ConfigLoader
from Scripts.utils.unattended import (
    agree,
    ask,
    make_exclusive,
    make_recorded,
    run_to_completion,
)
from Scripts.utils.validation import validate_operator_cidr as _validate_operator_cidr

VERSION = "1.0"
DEFAULT_DOMAIN = os.environ.get('NOAH_DOMAIN', '')


def _print_banner() -> None:
    """Print the NOAH ASCII logo, tagline and version.

    Shown only on interactive launches (TTY) so piped/CI output stays clean.
    """
    click.echo(rf"""
   _   _   ___      _     _   _
  | \ | | / _ \    / \   | | | |
  |  \| || | | |  / _ \  | |_| |
  | |\  || |_| | / ___ \ |  _  |
  |_| \_| \___/ /_/   \_\|_| |_|

  Network Operations & Automation Hub
  v{VERSION}
""")


def check_repository_root():
    """Check if the current directory is the root of the NOAH repository"""
    current_dir = Path.cwd()

    # Check for key repository files/directories that should exist in the root
    required_items = [
        'Scripts',
        'Ansible',
        'noah.py'
    ]

    missing_items = []
    for item in required_items:
        if not (current_dir / item).exists():
            missing_items.append(item)

    if missing_items:
        click.echo("❌ Error: NOAH must be run from the repository root directory!", err=True)
        click.echo("", err=True)
        click.echo(f"Current directory: {current_dir}", err=True)
        click.echo(f"Missing required items: {', '.join(missing_items)}", err=True)
        click.echo("", err=True)
        click.echo("💡 Please change to the NOAH repository root directory and try again:", err=True)
        click.echo("   cd /path/to/noah-repository", err=True)
        click.echo("   python noah.py <command>", err=True)
        sys.exit(1)

@click.group(invoke_without_command=True)
@click.version_option(version=VERSION, prog_name="NOAH")
@click.option('--non-interactive', is_flag=True, envvar='NOAH_NON_INTERACTIVE',
              help='Never ask a question: a missing value is an error naming its option.')
@click.option('--events', is_flag=True, envvar='NOAH_EVENTS',
              help='Also print progress as JSON lines, prefixed with "::noah:: ".')
@click.pass_context
def cli(ctx: click.Context, non_interactive: bool, events: bool) -> None:
    """NOAH - Network Operations & Automation Hub

    Automates deployment of open source information systems on Kubernetes
    """
    # In the environment, so that the commands this one runs behave the same.
    for name, wanted in (('NOAH_NON_INTERACTIVE', non_interactive), ('NOAH_EVENTS', events)):
        if wanted:
            os.environ[name] = '1'

    # Show the ASCII banner on interactive launches only (skipped when output
    # is piped/redirected or under CI, to keep machine-readable output clean).
    if sys.stdout.isatty():
        _print_banner()

    # No subcommand → show help and stop before building the heavy managers.
    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())
        ctx.exit()

    # Check if running from repository root before initializing
    check_repository_root()

    ctx.ensure_object(dict)
    ctx.obj['config'] = ConfigLoader()
    ctx.obj['cluster'] = ClusterManager(ctx.obj['config'])
    ctx.obj['secrets'] = SecretManager(ctx.obj['config'])

@cli.group()  # type: ignore
@click.pass_context
def cluster(ctx):
    """Manage Kubernetes cluster lifecycle"""

@cluster.command()
@click.option('--name', default='noah-cluster', help='Cluster name')
@click.option('--force', is_flag=True, help='Force deletion without confirmation')
@click.option('--keep-secrets/--purge-secrets', 'keep_secrets', default=True, show_default=True,
              help='Keep secrets and certificates after destruction (default). '
                   'Pass --purge-secrets to also delete the canonical store '
                   '(including the Cloudflare token), generated secrets, and certificates.')
@click.pass_context
def destroy(ctx, name, force, keep_secrets):
    """Destroy Kubernetes cluster and clean up resources"""
    destroy_cluster_command(ctx, name, force, keep_secrets, get_security_config)


# ──────────────────────────────────────────────────────────────────────
# v0.0.9 — GitOps bootstrap commands
# ──────────────────────────────────────────────────────────────────────

AWS_INVENTORY = Path('Infra') / 'aws' / 'infra-inventory.json'


def _inventory_node_ip(project_root: Path) -> str | None:
    """Compute node public IP from Infra/aws/infra-inventory.json, or None.

    OpenTofu writes the file on apply and deletes it on destroy, and every
    apply allocates a new Elastic IP. When the file exists, its address is the
    current one; the canonical store may still hold a released one.
    """
    path = project_root / AWS_INVENTORY
    if not path.exists():
        return None
    from Scripts.garage.garage_deploy import GarageDeployError, load_infra_inventory
    try:
        data = load_infra_inventory(path)
    except GarageDeployError as exc:
        raise click.ClickException(str(exc)) from exc
    return (data.get('compute_node') or {}).get('public_ip')


@cluster.command()
@click.option('--node', default=None, help='Single node IP (default single-node mode)')
@click.option('--nodes', default=None,
              help='Comma-separated IPs for multi-node mode (>=3, odd)')
@click.option('--multi-node', 'ha', is_flag=True, default=False,
              help='Multi-node control plane: 3+ servers sharing embedded-etcd '
                   'quorum. Buys quorum and scheduling capacity, not a redundant '
                   'entry point — ingress and DNS still resolve to one node')
@click.option('--domain', default=None,
              help='Primary domain for the cluster '
                   '(default: the domain recorded by `setup gitops`)')
@click.option('--flux-repo', default=None,
              help='GitOps repository URL, HTTPS or SSH '
                   "(default: this repo's origin remote)")
@click.option('--flux-branch', default='main', show_default=True, help='GitOps branch')
@click.option('--flux-path', default='clusters/production', show_default=True,
              help='Path inside the GitOps repo Flux will reconcile')
@click.option('--ssh-user', default='ubuntu', show_default=True, help='SSH user on target nodes')
@click.option('--ssh-key', default=None, help='SSH private key path for Ansible (optional)')
@click.option('--age-key-file', default='Age/keys.txt', show_default=True,
              help='Path to the Age private key file')
@click.option('--k3s-version', default=None,
              help='Override K3s version (default: pinned in the role)')
@click.option('--force-reset', is_flag=True, default=False,
              help='Allow bootstrap on top of an existing K3s install (DESTRUCTIVE)')
@click.option('--git-token', default=None, envvar=['GIT_TOKEN', 'GITHUB_TOKEN'],
              help='API token for your git provider (GitHub/GitLab/Gitea) — '
                   'auto-registers the SSH deploy key and skips the manual prompt. '
                   'Also read from $GIT_TOKEN or $GITHUB_TOKEN.')
@click.option('--git-provider', default=None,
              type=click.Choice(['github', 'gitlab', 'gitea'], case_sensitive=False),
              help='Force git provider for deploy-key API (auto-detected from URL by default). '
                   'Use for self-hosted GitLab or Gitea instances.')
@click.option('--no-wait', is_flag=True, default=False,
              help='Skip the post-bootstrap readiness wait/verdict (reconciliation is async).')
@click.option('--verify-timeout', default=600, show_default=True,
              help='Seconds to wait for Flux to converge after bootstrap.')
@click.option('--url-timeout', 'url_timeout', default=300, show_default=True,
              help='Seconds to wait for the public URLs to become reachable after Flux converges.')
@click.option('--host-firewall/--no-host-firewall', 'host_firewall', default=None,
              help='Close the node with an nftables input filter before K3s '
                   '(role host-firewall). Default: off on the AWS target, whose '
                   'security group filters; on everywhere else.')
@click.option('--operator-cidr', default=None,
              help='Only source allowed to reach SSH and the Kubernetes API, e.g. '
                   '203.0.113.7/32. Required: the Cilium host policy (every target) and '
                   'the nftables host firewall use it.')
@click.option('--force-host-firewall', is_flag=True, default=False,
              help='Install the host firewall even over an active ufw or firewalld.')
@click.option('--skip-preflight', is_flag=True, default=False,
              help='Do not check the host contract (`cluster preflight`) first.')
@click.pass_context
def bootstrap(ctx, node, nodes, ha, domain, flux_repo, flux_branch, flux_path,
              ssh_user, ssh_key, age_key_file, k3s_version, force_reset,
              git_token, git_provider, no_wait, verify_timeout, url_timeout,
              host_firewall, operator_cidr, force_host_firewall, skip_preflight):
    """Provision K3s + bootstrap FluxCD against a GitOps repo (SSH deploy key)."""
    from Scripts.security.canonical_store import get_canonical_store
    store = get_canonical_store(Path(__file__).parent)
    if ctx.get_parameter_source('git_token') is click.core.ParameterSource.COMMANDLINE:
        click.echo("⚠️  --git-token shows in the process list and the shell history: "
                   "prefer the GITHUB_TOKEN variable.", err=True)

    # H4: outside AWS nothing else closes the API server, kubelet and etcd.
    # The AWS target is recognised by its live inventory (deleted on destroy).
    if host_firewall is None:
        host_firewall = _inventory_node_ip(Path(__file__).parent) is None
    # Required on every target, AWS included (DESIGN.md F6): the Cilium host
    # policy opens SSH and the API to it through cluster-vars.
    operator_cidr = _validate_operator_cidr(operator_cidr)

    # Same fallback pattern as --node below: `setup gitops` records the domain
    # in the canonical store, and gitops/ lives in this repo, so its origin
    # remote IS the GitOps repo (run_bootstrap normalizes any URL form).
    # Explicit flags always win; prompt only when nothing is recorded.
    if not domain:
        domain = store.get_cluster_domain() or ask('Primary domain for the cluster', '--domain')
    # cluster-vars gets NODE_PUBLIC_IP from the canonical store, and DNS follows
    # it. After a destroy/apply the Elastic IP has changed: refuse a stale one.
    inventory_ip = _inventory_node_ip(Path(__file__).parent)
    recorded_ip = store.get_node_public_ip()
    if inventory_ip and recorded_ip != inventory_ip:
        raise click.UsageError(
            f"The recorded node IP ({recorded_ip or 'none'}) is not the compute "
            f"node's Elastic IP in {AWS_INVENTORY} ({inventory_ip}); DNS would "
            f"point at the wrong address. Run `python3 noah.py setup gitops "
            f"--domain {domain}` first: it records the inventory address."
        )
    if not flux_repo:
        try:
            r = subprocess.run(['git', '-C', str(Path(__file__).parent),
                                'remote', 'get-url', 'origin'],
                               capture_output=True, text=True, check=True)
            flux_repo = r.stdout.strip()
        except (subprocess.CalledProcessError, FileNotFoundError):
            flux_repo = ''
        flux_repo = flux_repo or ask('GitOps repository URL (HTTPS or SSH)', '--flux-repo')

    # Single-node mode: default --node to the public IP recorded by `setup gitops
    # --node-ip` so the operator doesn't re-enter the same IP. If nothing was
    # recorded, prompt for it rather than erroring out. An explicit --node always
    # wins; --nodes / --ha are unaffected (HA mode still requires explicit --nodes).
    if not node and not nodes and not ha:
        node = store.get_node_public_ip() or ask('Single node IP (single-node mode)', '--node')

    rc = cluster_bootstrap(
        node=node,
        nodes=nodes,
        ha=ha,
        domain=domain,
        flux_repo=flux_repo,
        ssh_user=ssh_user,
        ssh_key=ssh_key,
        age_key_file=Path(age_key_file),
        k3s_version=k3s_version,
        flux_branch=flux_branch,
        flux_path=flux_path,
        force_reset=force_reset,
        ansible_dir=Path('Ansible').resolve(),
        git_token=git_token,
        git_provider=git_provider,
        host_firewall=host_firewall,
        operator_cidr=operator_cidr,
        host_firewall_force=force_host_firewall,
        preflight=not skip_preflight,
    )

    # Ansible finishing only means Flux was *installed*; reconciliation of the
    # apps is asynchronous. Wait for convergence and print a clear verdict so
    # the operator knows whether the cluster actually deployed.
    if rc == 0 and not no_wait:
        from Scripts.cluster_create.verify_utils import verify_deployment
        if not verify_deployment(domain=domain, timeout=verify_timeout, url_timeout=url_timeout):
            rc = 1
        elif domain:
            # A mail failure is reported, not fatal: the platform is up.
            from Scripts.cluster_create.welcome_mail import send_welcome_mail
            send_welcome_mail(domain)
    elif rc == 0 and no_wait:
        click.echo("\nℹ️  Flux reconciles asynchronously. Check the deployment with:")
        click.echo("     python3 noah.py cluster verify")

    sys.exit(rc)


@cluster.command('clean-dns')
@click.option('--domain', default=None, help='Default: the recorded one.')
@click.option('--yes', is_flag=True, help='Do not ask before deleting.')
def clean_dns(domain, yes):
    """Delete the Cloudflare records NOAH created. Once the machines are gone, not before"""
    import requests

    from Scripts.installer.dns import delete_records, owned_records, read_records
    from Scripts.installer.steps import fresh_store
    store = fresh_store(Path.cwd())
    domain = domain or (store.get_cluster_domain() if store else None) or ask('Domain', '--domain')
    token = store.get_service_secrets('cloudflare').get('api_token') if store else None
    if not token:
        raise click.ClickException("No Cloudflare token recorded.")
    try:
        zone, records = read_records(token, domain)
        owned = owned_records(records, domain)
        if not owned:
            click.echo(f"✅ No record of NOAH left under {domain}.")
            return
        for record in owned:
            click.echo(f"  {record['type']:<5} {record['name']}")
        if not yes:
            agree(f"Delete these {len(owned)} records?", '--yes', abort=True)
        delete_records(token, zone, owned)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    except requests.RequestException as exc:
        raise click.ClickException(f"Cloudflare: {type(exc).__name__}. Run it again.") from exc
    click.echo(f"✅ {len(owned)} records deleted.")

@cluster.command('welcome-mail')
@click.option('--domain', default=None, help='Default: the domain recorded by `setup gitops`.')
def welcome_mail(domain):
    """Mail the URLs and account names (no password) to akadmin@<domain>, and check delivery."""
    from Scripts.cluster_create.flux_utils import _require_kubeconfig
    from Scripts.cluster_create.welcome_mail import send_welcome_mail
    from Scripts.security.canonical_store import get_canonical_store

    domain = domain or get_canonical_store(Path(__file__).parent).get_cluster_domain()
    if not domain:
        raise click.UsageError("No domain recorded: pass --domain.")
    _require_kubeconfig()
    sys.exit(0 if send_welcome_mail(domain) else 1)


@cluster.command('add-nodes')
@click.option('--primary', required=True, help='IP of the existing primary node')
@click.option('--nodes', required=True, help='Comma-separated IPs of NEW joiner nodes')
@click.option('--ssh-user', default='ubuntu', show_default=True)
@click.option('--ssh-key', default=None, help='SSH private key path (optional)')
@click.option('--k3s-version', default=None)
@click.pass_context
def add_nodes(ctx, primary, nodes, ssh_user, ssh_key, k3s_version):
    """Scale a single-node cluster to HA by joining new server nodes."""
    new_nodes = [n.strip() for n in nodes.split(',') if n.strip()]
    rc = cluster_add_nodes(
        primary=primary,
        new_nodes=new_nodes,
        ssh_user=ssh_user,
        ssh_key=ssh_key,
        ansible_dir=Path('Ansible').resolve(),
        k3s_version=k3s_version,
    )
    sys.exit(rc)


@cluster.command('preflight')
@click.option('--node', default=None,
              help='Address to SSH to (default: the node IP recorded by `setup gitops`)')
@click.option('--ssh-user', default='ubuntu', show_default=True, help='SSH user on the node')
@click.option('--ssh-key', default=None, help='SSH private key path (optional)')
@click.option('--node-ip', 'node_ip', default=None,
              help='Public address DNS will publish; used to tell the topology '
                   '(default: the AWS inventory, else the recorded node IP)')
@click.option('--with-stalwart', 'with_stalwart', is_flag=True, default=False,
              help='Also check outbound TCP 25 (implied when Stalwart is enabled in gitops/)')
@click.pass_context
def cluster_preflight(ctx, node, ssh_user, ssh_key, node_ip, with_stalwart):
    """Check the host contract over SSH, without changing anything."""
    from Scripts.cluster_create.preflight_utils import run_preflight
    from Scripts.gitops.gitops_init import app_enabled
    from Scripts.security.canonical_store import get_canonical_store

    root = Path(__file__).parent
    recorded = get_canonical_store(root).get_node_public_ip()
    node_ip = node_ip or _inventory_node_ip(root) or recorded
    node = node or recorded or ask('Node address', '--node')
    passed, _ = run_preflight(
        node=node, ssh_user=ssh_user, ssh_key=ssh_key, node_ip=node_ip,
        with_stalwart=with_stalwart or app_enabled(root / 'gitops', 'stalwart'),
        project_root=root,
    )
    sys.exit(0 if passed else 1)


@cluster.command('status')
@click.pass_context
def cluster_status(ctx):
    """Show node, etcd quorum, and FluxCD reconciliation state."""
    sys.exit(show_cluster_status_v2())


@cluster.command('verify')
@click.option('--domain', default=None, help='Cluster domain (defaults to the value stored in the canonical store)')
@click.option('--timeout', default=600, show_default=True, help='Seconds to wait for Flux to converge')
@click.option('--url-timeout', 'url_timeout', default=300, show_default=True,
              help='Seconds to wait for the public URLs to become reachable (HTTPS) after Flux converges')
@click.pass_context
def cluster_verify(ctx, domain, timeout, url_timeout):
    """Wait for Flux to converge and the URLs to serve, then print a pass/fail verdict."""
    from Scripts.cluster_create.verify_utils import verify_deployment
    if not domain:
        from Scripts.security.canonical_store import get_canonical_store  # type: ignore
        domain = get_canonical_store().get_cluster_domain()
    ok = verify_deployment(domain=domain, timeout=timeout, url_timeout=url_timeout)
    sys.exit(0 if ok else 1)


@cli.group()  # type: ignore
@click.pass_context
def flux(ctx):
    """Interact with the FluxCD GitOps controller."""


@flux.command('sync')
@click.pass_context
def flux_sync(ctx):
    """Force immediate reconciliation of every Kustomization + HelmRelease."""
    sys.exit(flux_cmd_sync())


@flux.command('status')
@click.pass_context
def flux_status_cmd(ctx):
    """Show the state of every Flux resource in the cluster."""
    sys.exit(flux_cmd_status())


@flux.command('logs')
@click.option('-f', '--follow', is_flag=True, default=False, help='Stream new log lines')
@click.option('--tail', type=int, default=100, show_default=True, help='Lines per controller')
@click.pass_context
def flux_logs(ctx, follow, tail):
    """Aggregate logs from the Flux controllers."""
    sys.exit(flux_cmd_logs(follow=follow, tail=tail))


# ──────────────────────────────────────────────────────────────────────
# Garage — object storage OUTSIDE the cluster (Specs/Garage.md)
# ──────────────────────────────────────────────────────────────────────
#
# Garage is the one component that lives outside the cluster and out of reach
# of the compute node. That double externality is what makes ZFS-snapshot
# immutability worth anything, so the refusals below are not ergonomics: a
# shared SSH key, an administration secret in the canonical store, or a
# replication factor above the node count each undo it, and only the last one
# would ever announce itself.

@cli.group()  # type: ignore
@click.pass_context
def garage(ctx):
    """Deploy and provision Garage object storage (outside the cluster)"""


@garage.group('admin')  # type: ignore
@click.pass_context
def garage_admin(ctx):
    """Secret domain 3 — never readable from the compute node"""


@garage_admin.command('init')
@click.option('--force', is_flag=True, default=False,
              help='Regenerate the identity. DESTROYS access to every secret already filed under it.')
@click.pass_context
def garage_admin_init(ctx, force):
    """Create Age/garage-admin.txt, the second Age identity.

    It is never transmitted to any node and never leaves the operator
    workstation. Everything that grants access to the Garage data is encrypted
    to it: node SSH key, rpc_secret, admin token, owner S3 key, cloud provider
    credentials, OpenTofu state passphrase.
    """
    from Scripts.garage.admin_store import (
        create_admin_identity,
        ensure_admin_secrets,
        get_admin_store,
    )
    root = Path.cwd()
    click.echo("[VERBOSE] Creating the Garage administration secret domain...")
    key_file = create_admin_identity(root, force=force)
    click.echo(f"✅ Administration identity: {key_file}")
    ensure_admin_secrets(get_admin_store(root))
    click.echo("✅ Administration secrets filed in Secrets/garage-admin.enc.yaml")
    click.echo("")
    click.echo("⚠️  Back this identity up OFFLINE. It is the only copy, and the")
    click.echo("   cluster's Age key cannot decrypt what it protects — which is")
    click.echo("   the entire point (Garage.md §3.1).")


@garage_admin.command('show')
@click.option('--field', default=None,
              help='Print one field raw (for scripting). Without it, only key names are listed.')
@click.pass_context
def garage_admin_show(ctx, field):
    """List the administration secret NAMES, or print one value."""
    from Scripts.garage.admin_store import ADMIN_SERVICE, get_admin_store
    store = get_admin_store(Path.cwd())
    secrets_map = store.get_service_secrets(ADMIN_SERVICE)
    if field:
        if field not in secrets_map:
            raise click.UsageError(
                f"No `{field}` in the administration store. Available: "
                f"{', '.join(sorted(secrets_map))}"
            )
        click.echo(secrets_map[field], nl=False)
        return
    # Names only by default: printing an administration secret because someone
    # typed `show` is how it ends up in a scrollback buffer, then in a paste.
    click.echo("Garage administration secrets (values hidden — use --field):")
    for name in sorted(secrets_map):
        click.echo(f"  {name}")


@garage_admin.command('set-cloud')
@click.option('--provider', default='aws', show_default=True)
@click.option('--access-key-id', default=None)
@click.option('--secret-access-key', default=None)
@click.option('--region', default=None)
@click.option('--field', 'fields', multiple=True, metavar='NAME=VALUE',
              help='Provider field, repeatable. ovh: client_id, client_secret, '
                   'project_service.')
@click.option('--stdin', 'from_stdin', is_flag=True,
              help='Read the fields as one JSON object on standard input. The other '
                   'options show the secret in the process list and shell history.')
@click.pass_context
def garage_admin_set_cloud(ctx, provider, access_key_id, secret_access_key, region, fields, from_stdin):
    """File the cloud provider API credentials in secret domain 3 (G13).

    A token able to snapshot the Garage volumes reads all of Garage without
    ever touching a machine. It therefore has exactly the status of the
    administration SSH key — never ~/.aws/credentials, never a .tfvars.
    """
    from Scripts.garage.admin_store import (
        CLOUD_FIELDS,
        get_admin_store,
        set_cloud_credentials,
    )

    values = {}
    if access_key_id:
        values['access_key_id'] = access_key_id
    if secret_access_key:
        values['secret_access_key'] = secret_access_key
    if region:
        values['region'] = region
    for field in fields:
        name, _, value = field.partition('=')
        values[name] = value
    if {'secret_access_key', 'client_secret', 'session_token'} & set(values):
        click.echo("⚠️  A secret on the command line shows in the process list and the "
                   "shell history: prefer --stdin.", err=True)
    if from_stdin:
        import json
        try:
            values.update(json.load(sys.stdin))
        except ValueError as exc:
            raise click.UsageError(f"--stdin expects a JSON object: {exc}") from exc
    # E10: a misspelt name would be stored under a key nothing ever reads.
    if provider not in CLOUD_FIELDS:
        raise click.UsageError(f"Unknown provider {provider!r}: {', '.join(CLOUD_FIELDS)}.")
    unknown = sorted(set(values) - set(CLOUD_FIELDS[provider]))
    if unknown:
        raise click.UsageError(
            f"Unknown field for {provider}: {', '.join(unknown)}. "
            f"Expected: {', '.join(CLOUD_FIELDS[provider])}.")
    if not any(values.values()):
        raise click.UsageError(
            "Nothing to set. Pass --access-key-id and --secret-access-key (aws), "
            "or --field NAME=VALUE.")
    set_cloud_credentials(get_admin_store(Path.cwd()), provider, **values)
    click.echo(f"✅ {provider} credentials filed in Secrets/garage-admin.enc.yaml")


@garage.command('deploy')
@click.option('--nodes', default=None,
              help='Comma-separated node addresses (manual form, used on physical machines)')
@click.option('--from-infra', default=None,
              help='Path to infra-inventory.json produced by Infra/<target>/ (§16.3)')
@click.option('--ssh-user', default='ubuntu', show_default=True)
@click.option('--ssh-key', default=None,
              help='SSH private key. Omit it: NOAH materialises the domain-3 key. A key shared with the cluster is REFUSED.')
@click.option('--bastion-user', default=None, help='SSH user on the jump host (defaults to --ssh-user)')
@click.option('--replication-factor', type=int, default=None,
              help='Force a factor BELOW the node count (legitimate trial). Above it is refused.')
@click.option('--domain', default=None, help='Domain publishing the S3 endpoint')
@click.option('--capacity', default='20G', show_default=True, help='Capacity advertised per node (manual form)')
@click.option('--data-device', default=None,
              help='Deterministic /dev/disk/by-id/... path (manual form). A short name is refused.')
@click.option('--zones', default=None, help='Comma-separated Garage zones (defaults per §4.1)')
@click.option('--tls/--no-tls', 'tls_enabled', default=True, show_default=True,
              help='--no-tls serves S3 in the clear. Explicit by design (G6): never an implicit default.')
@click.option('--skip-nat', is_flag=True, default=False,
              help='Skip the compute-node routing play (physical machines, where it is moot)')
@click.option('--compute-ssh-key', default=None, help='SSH key for the compute node (cluster key, not the Garage one)')
@click.pass_context
def garage_deploy_cmd(ctx, nodes, from_infra, ssh_user, ssh_key, bastion_user,
                      replication_factor, domain, capacity, data_device, zones,
                      tls_enabled, skip_nat, compute_ssh_key):
    """Deploy Garage on its nodes (ZFS, binary, config, cluster)."""
    from Scripts.garage.garage_deploy import run_deploy
    from Scripts.security.canonical_store import get_canonical_store

    click.echo("[VERBOSE] Starting Garage deployment...")
    root = Path.cwd()
    if not domain:
        domain = get_canonical_store(root).get_cluster_domain() or DEFAULT_DOMAIN

    sys.exit(run_deploy(
        nodes=nodes, from_infra=from_infra, ssh_user=ssh_user, ssh_key=ssh_key,
        bastion_user=bastion_user, replication_factor=replication_factor,
        domain=domain, capacity=capacity, data_device=data_device, zones=zones,
        tls_enabled=tls_enabled, skip_nat=skip_nat, compute_ssh_key=compute_ssh_key,
        project_root=root, ansible_dir=root / 'Ansible',
    ))


@garage.command('provision')
@click.option('--nodes', default=None, help='Comma-separated node addresses')
@click.option('--from-infra', default=None, help='Path to infra-inventory.json')
@click.option('--ssh-user', default='ubuntu', show_default=True)
@click.option('--ssh-key', default=None, help='SSH private key (defaults to the domain-3 key)')
@click.option('--bastion-user', default=None)
@click.pass_context
def garage_provision_cmd(ctx, nodes, from_infra, ssh_user, ssh_key, bastion_user):
    """Create the buckets and import the S3 keys.

    The credentials are generated by NOAH, persisted in the canonical store,
    THEN imposed on Garage by `key import` (§6.2, G2) — never the other way
    round. A replay creates no duplicate key and modifies no bucket.
    """
    from Scripts.garage.garage_provision import run_provision
    click.echo("[VERBOSE] Starting Garage provisioning...")
    sys.exit(run_provision(
        nodes=nodes, from_infra=from_infra, ssh_user=ssh_user, ssh_key=ssh_key,
        bastion_user=bastion_user, project_root=Path.cwd(),
    ))


@garage.command('status')
@click.option('--nodes', default=None, help='Comma-separated node addresses')
@click.option('--from-infra', default=None, help='Path to infra-inventory.json')
@click.option('--ssh-user', default='ubuntu', show_default=True)
@click.option('--ssh-key', default=None)
@click.option('--bastion-user', default=None)
@click.pass_context
def garage_status_cmd(ctx, nodes, from_infra, ssh_user, ssh_key, bastion_user):
    """Show the cluster state, the applied layout and the buckets."""
    from Scripts.garage.garage_deploy import run_status
    click.echo("[VERBOSE] Gathering Garage status information...")
    sys.exit(run_status(
        nodes=nodes, from_infra=from_infra, ssh_user=ssh_user, ssh_key=ssh_key,
        bastion_user=bastion_user, project_root=Path.cwd(),
    ))


@garage.command('nat')
@click.option('--from-infra', required=True, help='Path to infra-inventory.json')
@click.option('--ssh-user', default='ubuntu', show_default=True)
@click.option('--compute-ssh-key', default=None, help='SSH key for the compute node (the CLUSTER key)')
@click.pass_context
def garage_nat_cmd(ctx, from_infra, ssh_user, compute_ssh_key):
    """Route the Garage nodes' egress through the compute node (G19).

    A BOOTSTRAP PREREQUISITE, not a day-2 operation: in the private-subnet
    topology the Garage nodes have no egress at all until this has run, and the
    roles that need it fail by hanging rather than by refusing.
    """
    from Scripts.garage.garage_deploy import run_deploy
    root = Path.cwd()
    click.echo("[VERBOSE] Configuring egress routing on the compute node...")
    sys.exit(run_deploy(
        nodes=None, from_infra=from_infra, ssh_user=ssh_user, ssh_key=None,
        bastion_user=None, replication_factor=None, domain=DEFAULT_DOMAIN,
        capacity='20G', data_device=None, zones=None, tls_enabled=True,
        skip_nat=False, compute_ssh_key=compute_ssh_key,
        project_root=root, ansible_dir=root / 'Ansible', nat_only=True,
    ))


@garage.group('infra')  # type: ignore
@click.pass_context
def garage_infra(ctx):
    """OpenTofu wrapper feeding Infra/<target>/ from secret domain 3"""


def _ssh_public_keys(root: Path) -> dict:
    """The two public keys Infra/<target>/ asks for. An exported TF_VAR_* wins:
    on a deployed platform another cluster key would replace the machine's."""
    from Scripts.garage.admin_store import ensure_ssh_key, get_admin_store
    keys = {}
    if not os.environ.get('TF_VAR_compute_ssh_public_key'):
        public_key = Path.home() / '.ssh' / 'id_ed25519.pub'
        if not public_key.exists():
            raise click.UsageError(
                f"{public_key} not found. Create it with `ssh-keygen -t ed25519`, or "
                "export TF_VAR_compute_ssh_public_key.")
        keys['TF_VAR_compute_ssh_public_key'] = public_key.read_text().strip()
    if not os.environ.get('TF_VAR_garage_ssh_public_key'):
        keys['TF_VAR_garage_ssh_public_key'] = ensure_ssh_key(get_admin_store(root))[1].strip()
    return keys


def _tofu(subcommand: list, target: str, extra_args: list | None = None,
          stdout=None) -> int:
    """Run `tofu` in Infra/<target>/ with the domain-3 environment.

    The state passphrase (G14) and the cloud credentials (G13) arrive through
    the environment, read from Secrets/garage-admin.enc.yaml. Neither ever
    touches a .tfvars — that file is gitignored precisely because it is where
    they would otherwise end up.
    """
    from Scripts.garage.admin_store import (
        get_admin_store,
        require_admin_identity,
        tofu_environment,
    )
    root = Path.cwd()
    require_admin_identity(root)
    infra_dir = root / 'Infra' / target
    if not infra_dir.exists():
        raise click.UsageError(
            f"{infra_dir} does not exist. Targets written so far: aws, ovh, "
            "baremetal (the latter has no code — write infra-inventory.json by hand)."
        )
    env = {**os.environ, **tofu_environment(get_admin_store(root), provider=target)}
    if not env.get('TF_VAR_state_passphrase'):
        raise click.UsageError(
            "No state passphrase in the administration store. Run "
            "`noah garage admin init` first: without it OpenTofu would write "
            "the whole topology to disk in the clear (G14)."
        )
    if subcommand[0] in ('plan', 'apply', 'destroy'):
        env.update(_ssh_public_keys(root))
    if os.environ.get('NOAH_NON_INTERACTIVE'):
        env['TF_INPUT'] = 'false'
    cmd = ['tofu', *subcommand, *(extra_args or [])]
    rc = run_to_completion(cmd, cwd=infra_dir, env=env, stdout=stdout)
    if subcommand[0] in ('apply', 'destroy'):  # even half-way: a machine may be new
        from Scripts.garage.garage_deploy import known_hosts_file
        known_hosts_file(root).unlink(missing_ok=True)
    if rc == 0 and subcommand == ['destroy']:
        from Scripts.security.canonical_store import get_canonical_store
        store = get_canonical_store(root)
        if store.is_cluster_deployed():
            store.set_cluster_deployed(False)
    return rc


def _public_ipv4(host: str) -> set:
    """A records of *host* as the Internet sees them, over DNS-over-HTTPS.

    Not the workstation's resolver: it may still cache "no such name" from
    before external-dns published the record. Cloudflare already hosts the zone.
    """
    import requests

    try:
        reply = requests.get('https://cloudflare-dns.com/dns-query',
                             params={'name': host, 'type': 'A'},
                             headers={'accept': 'application/dns-json'}, timeout=10)
        reply.raise_for_status()
        data = reply.json()
    except (requests.RequestException, ValueError) as exc:
        raise click.ClickException(f"Cannot resolve {host}: {exc}. Try again.") from exc
    # 0 = answer, 3 = no such name. Anything else is an outage, not a missing
    # record: going on would remove a reverse DNS already in place.
    if data.get('Status') not in (0, 3):
        raise click.ClickException(
            f"Cannot resolve {host}: DNS status {data.get('Status')}. Try again.")
    return {a['data'] for a in data.get('Answer', []) if a.get('type') == 1}


def _ovh_ptr_vars(root: Path) -> list:
    """`-var mail_ptr_domain` once mail.<domain> resolves to the instance.

    OVHcloud refuses a reverse DNS whose A record does not match, and
    external-dns publishes that record from the cluster: the first apply comes
    too early, one run after the bootstrap sets it.
    """
    import json

    from Scripts.security.canonical_store import get_canonical_store

    inventory = root / 'Infra' / 'ovh' / 'infra-inventory.json'
    if (not inventory.exists() or os.environ.get('TF_VAR_mail_ptr_domain')
            or os.environ.get('TF_VAR_mail_enabled', 'true').lower() == 'false'):
        return []
    address = json.loads(inventory.read_text())['compute_node']['public_ip']
    domain = get_canonical_store(root).get_cluster_domain()
    if not domain:
        return []
    host = f'mail.{domain}'
    found = _public_ipv4(host)
    if found != {address}:
        click.echo(f"ℹ️  Reverse DNS not set: {host} resolves to "
                   f"{', '.join(sorted(found)) or 'nothing'}, not {address}. Run the same "
                   "`garage infra apply` again once external-dns has published it.")
        return []
    return ['-var', f'mail_ptr_domain={host}']


def _ovh_garage_nodes(root: Path) -> int | None:
    """Garage nodes of the last apply, or None before the first one."""
    import json
    inventory = root / 'Infra' / 'ovh' / 'infra-inventory.json'
    if not inventory.exists():
        return None
    return len(json.loads(inventory.read_text()).get('garage_nodes') or [])


def _infra_vars(target: str, operator_cidr: str, node_count: int | None = None) -> list:
    """`-var` arguments of a target.

    On OVHcloud a first deployment creates 2 Garage nodes with the cluster's
    machine. After that, without --node-count, the number of nodes already
    deployed is repeated: another one would add machines or delete volumes.
    """
    args = ['-var', f'operator_cidr={operator_cidr}']
    if target == 'ovh':
        deployed = _ovh_garage_nodes(Path.cwd())
        if node_count is None:
            node_count = 2 if deployed is None else deployed
        if node_count < (deployed or 0):
            click.echo(f"⚠️  {deployed} Garage nodes are deployed, {node_count} requested: "
                       "OpenTofu will DELETE nodes and the data on their volumes.")
        return [*args, '-var', f'node_count={node_count}', *_ovh_ptr_vars(Path.cwd())]
    return [*args, '-var', f'node_count={2 if node_count is None else node_count}']


@garage_infra.command('init')
@click.option('--target', default='aws', show_default=True)
@click.pass_context
def garage_infra_init(ctx, target):
    """tofu init"""
    sys.exit(_tofu(['init'], target))


@garage_infra.command('plan')
@click.option('--target', default='aws', show_default=True)
@click.option('--operator-cidr', required=True,
              help='Prefix the operator reaches SSH from. 0.0.0.0/0 is refused (§16.7).')
@click.option('--node-count', type=int, default=None, help='Garage nodes: 2 (development) or 3 (production). Default: 2; on ovh, those already deployed after the first apply, and 0 means none (NO BACKUP).')
@click.option('--out', default=None, type=click.Path(dir_okay=False),
              help='Save the plan (encrypted), for `apply --plan`. A summary without '
                   'values goes beside it, in <name>.json.')
@click.pass_context
def garage_infra_plan(ctx, target, operator_cidr, node_count, out):
    """tofu plan"""
    args = _infra_vars(target, operator_cidr, node_count)
    if out:
        args.append(f'-out={Path(out).resolve()}')
    rc = _tofu(['plan'], target, args)
    if rc == 0 and out:
        _summarise_plan(target, Path(out).resolve())
    sys.exit(rc)


def _summarise_plan(target: str, plan: Path) -> None:
    """Write what the plan changes, names only: its values include secrets."""
    import json
    import tempfile
    with tempfile.TemporaryFile() as raw:
        if _tofu(['show', '-json'], target, [str(plan)], stdout=raw):
            raise click.ClickException("The saved plan cannot be read.")
        raw.seek(0)
        changes = json.load(raw).get('resource_changes', [])
    plan.with_suffix('.json').write_text(json.dumps([
        {'action': '+'.join(c['change']['actions']), 'type': c['type'], 'address': c['address']}
        for c in changes if c['change']['actions'] not in (['no-op'], ['read'])]))


@garage_infra.command('apply')
@click.option('--target', default='aws', show_default=True)
@click.option('--operator-cidr', default=None, help='Required without --plan.')
@click.option('--node-count', type=int, default=None, help='Garage nodes: see `plan --help`')
@click.option('--auto-approve', is_flag=True, default=False)
@click.option('--plan', 'plan', default=None, type=click.Path(exists=True, dir_okay=False),
              help='Apply exactly this plan, saved by `plan --out`. No other option is needed.')
@click.pass_context
def garage_infra_apply(ctx, target, operator_cidr, node_count, auto_approve, plan):
    """tofu apply"""
    if plan:
        sys.exit(_tofu(['apply'], target, [str(Path(plan).resolve())]))
    operator_cidr = operator_cidr or ask('Operator prefix (<your-ip>/32)', '--operator-cidr')
    args = _infra_vars(target, operator_cidr, node_count)
    if auto_approve:
        args.append('-auto-approve')
    sys.exit(_tofu(['apply'], target, args))


@garage_infra.command('power')
@click.argument('state', type=click.Choice(['running', 'stopped']))
@click.option('--target', default='aws', show_default=True)
@click.option('--operator-cidr', required=True)
@click.option('--node-count', type=int, default=None, help='Garage nodes: see `plan --help`')
@click.pass_context
def garage_infra_power(ctx, state, target, operator_cidr, node_count):
    """Stop or start the machines without destroying anything (G12).

    Stopping is NOT free: most of the monthly cost — EBS volumes and the public
    IPv4 address — runs with the machines off. `destroy` is the
    end-of-campaign lever, and it is safe because everything is
    reconstructible.
    """
    if (target == 'ovh' and node_count is None
            and not (Path.cwd() / 'Infra' / 'ovh' / 'infra-inventory.json').exists()):
        # Applied without a prompt: a wrong count would delete the volumes.
        raise click.UsageError(
            "Infra/ovh/infra-inventory.json is missing, so the number of Garage "
            "nodes is unknown. Give --node-count (0 without a Garage tier).")
    sys.exit(_tofu(['apply'], target, [
        *_infra_vars(target, operator_cidr, node_count),
        '-var', f'power_state={state}',
        '-auto-approve',
    ]))


@garage_infra.command('destroy')
@click.option('--target', default='aws', show_default=True)
@click.option('--operator-cidr', required=True)
@click.option('--auto-approve', is_flag=True, default=False,
              help="Skip both confirmations, this command's and OpenTofu's "
                   "(needed without a terminal: they cannot both read stdin).")
@click.pass_context
def garage_infra_destroy(ctx, target, operator_cidr, auto_approve):
    """tofu destroy — on AWS, then CHECK that no Spot request survived."""
    args = ['-var', f'operator_cidr={operator_cidr}']
    if auto_approve:
        args.append('-auto-approve')
    else:
        agree(f"Destroy every machine of Infra/{target}?", '--auto-approve', abort=True)
    rc = _tofu(['destroy'], target, args)
    if target != 'aws':  # Spot requests exist on AWS only
        sys.exit(rc)
    click.echo("")
    click.echo("⚠️  Now check that no persistent Spot request survived:")
    click.echo("     aws ec2 describe-spot-instance-requests \\")
    click.echo("         --filters Name=state,Values=open,active --region eu-west-3")
    click.echo("   It must return nothing. An uncancelled request relaunches an")
    click.echo("   instance OUTSIDE the state that bills until someone notices.")
    click.echo("   The provider cancels it from 5.86.0 on — the floor pinned in")
    click.echo("   required_providers (§16.2, V11) — but only for instances still in")
    click.echo("   the state: one terminated from the console first is dropped at")
    click.echo("   refresh and its request is left open. Cancel any survivor with")
    click.echo("     aws ec2 cancel-spot-instance-requests --spot-instance-request-ids <id>")
    sys.exit(rc)


@cli.group()  # type: ignore
@click.pass_context
def certificates(ctx):
    """Manage TLS certificates"""

@certificates.command()
@click.option('--domain', default=DEFAULT_DOMAIN, help='Domain for TLS certificates')
@click.option('--force', is_flag=True, help='Force regeneration of existing certificates')
@click.pass_context
def generate_certs(ctx, domain, force):
    """Generate self-signed TLS certificates"""
    certs_dir = Path("Certificates")

    if certs_dir.exists() and any(certs_dir.glob("*.crt")) and not force:
        click.echo("[VERBOSE] TLS certificates already exist. Use --force to regenerate.")
        return

    click.echo(f"[VERBOSE] Generating TLS certificates for domain: {domain}")
    ctx.obj['secrets'].generate_tls_certificates(domain)
    click.echo(f"✓ TLS certificates generated for {domain}")

@certificates.command()
@click.pass_context
def list(ctx):
    """List existing TLS certificates"""
    click.echo("[VERBOSE] Listing TLS certificates...")
    ctx.obj['secrets'].list_certificates()

@certificates.command()
@click.option('--namespace', default='cert-manager', help='Kubernetes namespace')
@click.pass_context
def deploy_manager(ctx, namespace):
    """Deploy cert-manager for automatic certificate management"""
    click.echo("cert-manager is now managed by FluxCD. Run 'python3 noah.py flux sync' to reconcile.")

@cli.group()  # type: ignore
@click.pass_context
def password(ctx):
    """Manage Authentik admin passwords"""

@password.command()
@click.pass_context
def new(ctx):
    """Generate a new Authentik admin password"""
    click.echo("🔄 Regenerating Authentik admin password...")

    result, error = regenerate_authentik_password()
    if result:
        click.echo("✅ Password regenerated successfully!")
        click.echo("")
        click.echo("📋 Password Change Summary:")
        click.echo("=" * 50)
        click.echo(f"Old password: {result['old_password']}")
        click.echo(f"New password: {result['new_password']}")
        click.echo(f"Updated file: {result['updated_file']}")
        click.echo("=" * 50)
        click.echo("")
        click.echo("💡 The new password will be active after next deployment:")
        click.echo("   python noah.py deploy authentik")
        click.echo("   # or")
        click.echo("   python noah.py deploy core")
        click.echo("")
        click.echo("🔍 To view current credentials after deployment:")
        click.echo("   python noah.py password show")
    else:
        click.echo(f"❌ Failed to regenerate password: {error}", err=True)
        sys.exit(1)

@password.command()
@click.option('--domain', default=DEFAULT_DOMAIN, help='Domain for service URLs (defaults to the domain recorded by `setup gitops`)')
@click.pass_context
def show_password(ctx, domain):
    """Show current admin credentials for NOAH services"""
    click.echo("🔍 Current admin credentials:")
    click.echo("=" * 50)
    credentials, error = get_admin_credentials(domain=domain)
    if credentials:
        # External IP and resolution are node-level: identical for every service.
        node = credentials[0]
        if node.get('external_ip'):
            click.echo(f"🌐 External IP:  {node['external_ip']}")
        click.echo(f"📶 Resolution:   {node.get('resolution_status','unknown')}")
        for cred in credentials:
            click.echo("")
            click.echo(f"[{cred['service']}]")
            click.echo(f"📍 URL (HTTP):   {cred['http_url']}")
            click.echo(f"📍 URL (HTTPS):  {cred['https_url']}")
            click.echo(f"👤 Username:     {cred['admin_username']}")
            if cred.get('admin_email'):
                click.echo(f"📧 Email:        {cred['admin_email']}")
            click.echo(f"🔑 Password:     {cred['admin_password']}")
        click.echo("")
        click.echo("💡 Authentik accepts either the username or the email address")
        if node.get('resolution_status') in ('pending','lookup_error'):
            click.echo("💡 Node IP not resolved yet; ensure the cluster is reachable and DNS is configured.")
    else:
        click.echo(f"⚠️  Could not retrieve credentials: {error}")
        click.echo("💡 Check FluxCD reconciliation: python3 noah.py flux status")
    click.echo("=" * 50)


@cli.group()  # type: ignore
@click.pass_context
def setup(ctx):
    """Setup and initialize NOAH environment"""

@cli.group()  # type: ignore
@click.pass_context
def secrets(ctx):
    """Manage and validate service secrets"""

# Dynamically register rotate command (externalized) AFTER group definition
register_rotate_command(secrets)

@secrets.command()
@click.pass_context
def init(ctx):
    """Initialize Age keys and SOPS configuration"""
    click.echo("[VERBOSE] Starting secret management initialization...")
    click.echo("Initializing secret management...")

    # Create Age directory if it doesn't exist
    age_dir = Path("Age")
    age_dir.mkdir(exist_ok=True)

    click.echo("[VERBOSE] Initializing Age keys...")
    ctx.obj['secrets'].initialize_encryption()
    click.echo("[VERBOSE] SOPS configuration completed.")

@secrets.command()
@click.option('--service', required=True, help='Service name')
@click.option('--namespace', default='default', help='Kubernetes namespace')
@click.pass_context
def generate(ctx, service, namespace):
    """Generate encrypted secrets for a service"""
    # Ensure security is initialized
    ensure_security_initialized(ctx)

    click.echo("[VERBOSE] Starting secret generation process...")
    click.echo(f"[VERBOSE] Service: {service}")
    click.echo(f"[VERBOSE] Namespace: {namespace}")
    click.echo(f"Generating secrets for {service} in namespace {namespace}")
    ctx.obj['secrets'].generate_service_secrets(service)

## Legacy rotate command removed in favor of unified canonical rotate

@secrets.command()
@click.option('--service', required=True, help='Service to validate (authentik)')
@click.option('--namespace', default='authentik', help='Kubernetes namespace')
@click.option('--fix', is_flag=True, help='Automatically fix inconsistencies')
@click.pass_context
def validate(ctx, service, namespace, fix):
    """Validate service secrets consistency"""
    ensure_security_initialized(ctx)

    click.echo(f"🔍 Validating secrets for {service} in namespace {namespace}...")

    is_valid = ctx.obj['secrets'].validate_service_secrets(service, namespace)

    if is_valid:
        click.echo(f"✅ All secrets for {service} are consistent")
    else:
        click.echo(f"❌ Secret inconsistencies found for {service}")

        if fix:
            click.echo("🔧 Attempting to fix secret inconsistencies...")

            # Re-deploy with synchronized secrets
            if service == 'authentik':
                ctx.obj['secrets'].generate_service_secrets(service)
                click.echo(f"✅ Secrets regenerated for {service}. Run 'python3 noah.py flux sync' to apply.")
            else:
                click.echo(f"❌ Auto-fix not implemented for {service}")
        else:
            click.echo("💡 Run with --fix to automatically resolve inconsistencies")

@secrets.command(name='apply')
@click.option('--domain', help='Cluster domain (defaults to the value stored in the canonical store)')
@click.pass_context
def apply_secrets(ctx, domain):
    """Apply application secrets to the running cluster (out-of-band, no Git commit).

    Renders secrets from the canonical store and kubectl-applies them directly.
    Use after `secrets rotate` to propagate new secrets without re-bootstrapping.
    """
    from Scripts.gitops.gitops_init import apply_app_secrets
    try:
        apply_app_secrets(domain=domain, project_root=Path(__file__).parent,
                          print_status=print_status)
    except Exception as e:
        print_status(f"[ERROR] {e}", "ERROR")
        sys.exit(1)
    click.echo("✅ Application secrets applied to the cluster.")
    click.echo("💡 Authentik picks up changes automatically (Flux watches its values Secret).")
    click.echo("   Env-mounted consumers may need a restart, e.g.:")
    click.echo("     kubectl rollout restart deploy -n headlamp")

@secrets.command()
@click.option('--service', required=True, help='Service to regenerate secrets for')
@click.option('--namespace', default='authentik', help='Kubernetes namespace')
@click.pass_context
def regenerate(ctx, service, namespace):
    """Regenerate secrets for a service (preserves existing passwords)"""
    ensure_security_initialized(ctx)

    click.echo(f"🔄 Regenerating secrets for {service} in namespace {namespace}...")
    ctx.obj['secrets'].generate_service_secrets(service)
    click.echo(f"✅ Secrets regenerated for {service}")

@secrets.command(name='canonical')
@click.option('--show', is_flag=True, help='Display canonical secrets (redacted by default)')
@click.option('--service', help='Filter to a specific service')
@click.option('--raw', is_flag=True, help='Show raw secret values (unsafe; do not use in shared terminals)')
@click.pass_context
def canonical_secrets(ctx, show, service, raw):
    """Interact with canonical secrets store (read-only)."""
    from Scripts.security.canonical_store import get_canonical_store  # type: ignore
    store = get_canonical_store()
    data = store.data
    if not show:
        click.echo("Canonical secrets store present.")
        click.echo(f"Encrypted: {store.encrypted}")
        click.echo(f"Services: {', '.join(sorted(data.get('services', {}).keys()))}")
        click.echo("Use --show to display entries (redacted by default).")
        return
    services = data.get('services', {})
    target = {service: services.get(service, {})} if service else services
    click.echo("Canonical Secrets (" + ('RAW' if raw else 'REDACTED') + ")")
    click.echo("Integrity: " + data.get('integrity', 'n/a'))
    for svc, kv in sorted(target.items()):
        click.echo(f"\n[{svc}]")
        for k, v in sorted(kv.items()):
            if isinstance(v, dict) and 'value' in v:
                raw_val = v.get('value') or ''
                display_val = raw_val if raw else (raw_val[:4] + '...' if raw_val else '')
                ver = v.get('version', '?')
                rotated = v.get('rotated_at', '')
                click.echo(f"  {k}: {display_val}  (v{ver} rotated:{rotated})")
            else:
                display = v if raw else (v[:4] + '...' if v else '')
                click.echo(f"  {k}: {display}")

## Rotation command moved to Scripts/security/rotate_cli.py to simplify this file

@setup.command()
@click.option('--skip-deps', is_flag=True, help='Skip external dependency checks')
@click.option('--skip-tests', is_flag=True, help='Skip validation tests')
@click.option('--skip-dns-wizard', is_flag=True, help='Skip the interactive Cloudflare DNS wizard')
@click.pass_context
def initialize(ctx, skip_deps, skip_tests, skip_dns_wizard):
    """Initialize NOAH environment with all dependencies"""
    initialize_noah_environment(ctx, skip_deps, skip_tests, print_status, skip_dns_wizard)

@setup.command()
@click.option('--force', is_flag=True, help='Skip confirmation prompt')
def reset(force):
    """Remove everything created by setup initialize (venv, Age keys, secrets store, SOPS config)."""
    targets = [
        (Path(".venv"),      "Python virtual environment"),
        (Path("Age"),        "Age encryption keys"),
        (Path("Secrets"),    "Canonical secrets store"),
        (Path(".sops.yaml"), "SOPS configuration"),
    ]

    existing = [(p, desc) for p, desc in targets if p.exists()]
    if not existing:
        click.echo("Nothing to remove — environment is already clean.")
        return

    click.echo("The following will be permanently deleted:")
    for p, desc in existing:
        click.echo(f"  {p!s:<20} ({desc})")
    click.echo("")

    if not force and not agree("Proceed?", '--force', default=False):
        click.echo("Aborted.")
        return

    removed, failed = [], []
    for p, desc in existing:
        try:
            if p.is_dir():
                shutil.rmtree(p)
            else:
                p.unlink()
            removed.append(str(p))
            print_status(f"Removed {p}", "SUCCESS")
        except Exception as e:
            failed.append(str(p))
            print_status(f"Failed to remove {p}: {e}", "ERROR")

    click.echo("")
    if removed:
        click.echo(f"Removed: {', '.join(removed)}")
    if failed:
        click.echo(f"Failed:  {', '.join(failed)}")
        sys.exit(1)
    else:
        click.echo("Environment reset. Run 'python3 noah.py setup initialize' to start fresh.")

@setup.command()
@click.option('--domain', default=None,
              help='Your domain (replaces example.com / ${DOMAIN} throughout gitops/)')
@click.option('--node-ip', 'node_ip', default=None,
              help='Public IP (EC2 EIP) external-dns should publish; replaces '
                   '${NODE_PUBLIC_IP}. Defaults to compute_node.public_ip in '
                   'Infra/aws/infra-inventory.json when that file exists (a '
                   'different value is refused), else to the canonical store.')
@click.option('--profile', type=click.Choice(['minimal', 'full']), default=None,
              help='minimal: network and identity only. full: Nextcloud, Stalwart '
                   '(mail) and Jitsi (video) too. The --with/--without options below '
                   'adjust it. Without either, the current choice is kept. Once the '
                   'cluster is deployed, Nextcloud and Stalwart cannot be left out.')
@click.option('--with-nextcloud/--without-nextcloud', 'with_nextcloud', default=None,
              help='Deploy Nextcloud (files).')
@click.option('--with-stalwart/--without-stalwart', 'with_stalwart', default=None,
              help='Deploy the Stalwart mail server (sending outside needs outbound '
                   'TCP 25 and a PTR record on the node).')
@click.option('--with-jitsi/--without-jitsi', 'with_jitsi', default=None,
              help='Deploy Jitsi Meet at meet.<domain>, organisers signing in through '
                   'Authentik (needs inbound UDP 10000).')
@click.option('--with-crowdsec/--without-crowdsec', 'with_crowdsec', default=None,
              help='CrowdSec and its WAF in front of the web applications, in '
                   'observation: alerts, no ban. On by default, in both profiles; '
                   '--without-crowdsec leaves both out.')
@click.option('--with-backups/--without-backups', 'with_backups', default=None,
              help='Back up the databases, files and mail to Garage every day. '
                   'Default: on as soon as `garage provision` has run.')
@click.pass_context
def gitops(ctx, domain, node_ip, profile, with_nextcloud, with_stalwart, with_jitsi,
           with_crowdsec, with_backups):
    """Prepare gitops/: substitute domain, fill secrets, encrypt. Then git push to GitHub."""
    from Scripts.gitops.gitops_init import (
        PROFILES,
        app_enabled,
        crowdsec_enabled,
        setup_gitops,
    )
    from Scripts.security.canonical_store import get_canonical_store

    project_root = Path(__file__).parent
    domain = domain or ask('Your domain (e.g. example.com)', '--domain')

    # The AWS inventory, when present, holds the only address that is certainly
    # current: the store keeps the previous Elastic IP across a destroy/apply.
    inventory_ip = _inventory_node_ip(project_root)
    if inventory_ip:
        if node_ip and node_ip != inventory_ip:
            raise click.UsageError(
                f"--node-ip {node_ip} is not the compute node's Elastic IP in "
                f"{AWS_INVENTORY} ({inventory_ip}). Omit --node-ip to use it."
            )
        node_ip = inventory_ip
    elif not node_ip:
        node_ip = get_canonical_store(project_root).get_node_public_ip()

    click.echo("🚀 NOAH GitOps Repository Setup")
    click.echo("=" * 35)
    click.echo(f"  Domain  : {domain}")
    click.echo(f"  Node IP : {node_ip or '(none — ${NODE_PUBLIC_IP} left unsubstituted)'}")
    click.echo(f"  GitOps  : {project_root / 'gitops'}")
    click.echo(f"  Profile : {profile or '(none — current choice kept)'}")
    backups = {True: 'enabled', False: 'disabled', None: 'enabled if Garage is provisioned'}
    click.echo(f"  Backups : {backups[with_backups]}")
    click.echo("")

    try:
        setup_gitops(
            domain=domain,
            project_root=project_root,
            print_status=print_status,
            node_public_ip=node_ip,
            with_stalwart=with_stalwart,
            with_jitsi=with_jitsi,
            with_crowdsec=with_crowdsec,
            with_backups=with_backups,
            with_nextcloud=with_nextcloud,
            profile=profile,
        )
    except Exception as e:
        print_status(f"[ERROR] {e}", "ERROR")
        sys.exit(1)

    click.echo("")
    click.echo("✅ GitOps directory ready.")
    apps = [app for app in PROFILES['full'] if app_enabled(project_root / 'gitops', app)]
    click.echo(f"  Applications: network and identity{''.join(f', {app}' for app in apps)}")
    crowdsec = 'on, in observation' if crowdsec_enabled(project_root / 'gitops') else 'off'
    click.echo(f"  CrowdSec and WAF: {crowdsec}")
    click.echo("")

    # Auto-detect the current branch so the suggested commands match this
    # checkout. bootstrap now defaults --domain/--node to the values recorded
    # above and --flux-repo to the origin remote, but it tracks `main` unless
    # told otherwise — surface --flux-branch only when it matters.
    def _git(args):
        try:
            r = subprocess.run(['git', '-C', str(project_root), *args],
                               capture_output=True, text=True, check=True)
            return r.stdout.strip()
        except (subprocess.CalledProcessError, FileNotFoundError):
            return ''

    branch = _git(['rev-parse', '--abbrev-ref', 'HEAD']) or '<branch>'
    flux_branch_opt = f' --flux-branch {branch}' if branch not in ('main', '<branch>') else ''

    click.echo("Next steps:")
    click.echo("  1. Commit and push so Flux can reconcile this repo:")
    click.echo("       git add gitops/ && git commit -m 'chore: update GitOps configuration'")
    click.echo(f"       git push origin {branch}")
    click.echo("")
    click.echo("  2. Bootstrap the cluster (this repo is the Flux source — gitops/ lives here;")
    click.echo("     the domain and node IP recorded above are reused as defaults):")
    click.echo("       export GITHUB_TOKEN=<token>   # or GIT_TOKEN — auto-registers the deploy key")
    click.echo(f"       python3 noah.py cluster bootstrap{flux_branch_opt}")
    click.echo("     (co-located on the target node itself? add: --node 127.0.0.1)")

@setup.command()
def update_sops():
    """Update SOPS to the latest version"""
    click.echo("🔄 SOPS Version Update")
    click.echo("=" * 25)
    click.echo("")

    if update_sops_version():
        click.echo("")
        print_status("SOPS update completed successfully!", "SUCCESS")
    else:
        click.echo("")
        print_status("SOPS update failed - check messages above", "ERROR")
        sys.exit(1)

@setup.command()
@click.option('--yes', is_flag=True, help='Do not ask before committing and pushing.')
def publish(yes):
    """Commit gitops/, and nothing else, then push it for Flux"""
    from Scripts.installer.publish import publish_gitops
    publish_gitops(Path.cwd(), yes)

@setup.command('export-keys')
@click.argument('domain', type=click.Choice(['cluster', 'storage']))
@click.argument('output', type=click.Path(dir_okay=False))
@click.option('--passphrase-stdin', is_flag=True, help='Read the passphrase on standard input.')
def export_keys_cmd(domain, output, passphrase_stdin):
    """Save one of the two sets of keys in an encrypted file (open it with `age -d`)"""
    from Scripts.installer.escrow import export_keys
    passphrase = (sys.stdin.readline().rstrip('\n') if passphrase_stdin else
                  ask('Passphrase', '--passphrase-stdin', hide_input=True, confirmation_prompt=True))
    names = export_keys(Path.cwd(), domain, Path(output).resolve(), passphrase)
    click.echo(f"✅ {output}: {len(names)} files. Keep it OFF this machine, "
               "with its passphrase elsewhere, and apart from the other set of keys.")

@setup.command()
@click.pass_context
def doctor(ctx):
    """Diagnose NOAH environment and dependencies"""
    diagnose_noah_environment(ctx)

@cli.group()  # type: ignore
@click.pass_context
def backup(ctx):
    """Back up and restore Authentik, Nextcloud and Stalwart (needs cluster access)"""

@backup.command('run')
@click.argument('app', type=click.Choice(BACKUP_APPS))
def backup_run_cmd(app):
    """Back up one application now, and wait for the result"""
    from Scripts.backup.backup_ops import run_backup
    run_backup(app)

@backup.command('list')
@click.argument('app', type=click.Choice(BACKUP_APPS))
def backup_list_cmd(app):
    """Show the last successful backup and the snapshots it left"""
    from Scripts.backup.backup_ops import list_backups
    list_backups(app)

@backup.command('restore')
@click.argument('app', type=click.Choice(BACKUP_APPS))
@click.option('--snapshot', default='latest', show_default=True,
              help='Snapshot ID given by `backup list`')
@click.confirmation_option(prompt='This stops the application and replaces its current data. Continue?')
def backup_restore_cmd(app, snapshot):
    """Replace the data of one application with a snapshot"""
    from Scripts.backup.backup_ops import restore
    restore(app, snapshot)

@cli.group()  # type: ignore
@click.pass_context
def test(ctx):
    """Test deployed services"""

@test.command()
@click.pass_context
def sso(ctx):
    """Test SSO functionality"""
    click.echo("[VERBOSE] Starting SSO integration test...")
    click.echo("Testing SSO integration...")
    from Tests.sso_tester import SSOTester
    tester = SSOTester(ctx.obj['config'])
    click.echo("[VERBOSE] Executing authentication test...")
    if tester.test_authentication():
        click.echo("✓ SSO test successful")
        click.echo("[VERBOSE] All SSO tests passed")
    else:
        click.echo("✗ SSO test failed", err=True)
        click.echo("[VERBOSE] SSO test failed - check logs for details")
        sys.exit(1)

@test.command()
@click.option('--domain', default=DEFAULT_DOMAIN, help='Domain for services')
@click.pass_context
def headlamp(ctx, domain):
    """Test Headlamp Kubernetes Dashboard deployment and SSO integration"""
    click.echo("[VERBOSE] Starting Headlamp integration test...")
    click.echo("Testing Headlamp deployment and SSO integration...")
    from Tests.test_headlamp_sso import HeadlampSSOTester
    tester = HeadlampSSOTester(domain=domain)
    click.echo("[VERBOSE] Executing Headlamp tests...")
    if tester.run_all_tests():
        click.echo("✓ Headlamp test successful")
        click.echo("[VERBOSE] All Headlamp tests passed")
    else:
        click.echo("✗ Headlamp test failed", err=True)
        click.echo("[VERBOSE] Headlamp test failed - check logs for details")
        sys.exit(1)

@test.command()
@click.option('--domain', default=DEFAULT_DOMAIN, help='Domain for services')
@click.pass_context
def cilium(ctx, domain):
    """Test the Cilium GUI (Hubble UI) deployment and Authentik forward-auth integration"""
    click.echo("Testing the Cilium GUI (Hubble UI) deployment and Authentik integration...")
    from Tests.test_cilium_auth import CiliumAuthTester
    tester = CiliumAuthTester(domain=domain)
    if tester.run_all_tests():
        click.echo("✓ Cilium GUI test successful")
    else:
        click.echo("✗ Cilium GUI test failed", err=True)
        sys.exit(1)

@cli.command()  # type: ignore
@click.pass_context
def status(ctx):
    """Show status of all deployed services"""
    show_cluster_status(ctx)

@cli.group()  # type: ignore
@click.pass_context
def config(ctx):
    """Configuration management with dynamic domain support"""

@config.command()
@click.option('--service', help='Show configuration for specific service')
@click.option('--format', type=click.Choice(['yaml', 'json', 'env']), default='yaml', help='Output format')
@click.pass_context
def show(ctx, service, format):
    """Show current configuration"""
    from Scripts.utils.config_utils import show_configuration
    show_configuration(service, format, ctx)

@config.command()
@click.argument('service')
@click.option('--output', '-o', help='Output file path')
@click.option('--custom-values', help='Custom values YAML file to merge')
@click.pass_context
def helm_values(ctx, service, output, custom_values):
    """Generate Helm values for a service with dynamic domains"""
    from Scripts.utils.config_utils import generate_helm_values
    generate_helm_values(service, output, custom_values, ctx)

@config.command()
@click.pass_context
def domains(ctx):
    """List all service domains and FQDNs"""
    from Scripts.utils.config_utils import show_domains
    show_domains(ctx)

@config.command()
@click.argument('service')
@click.option('--domain', help='Override service domain')
@click.option('--subdomain', help='Override service subdomain')
@click.option('--namespace', help='Override service namespace')
@click.pass_context
def override(ctx, service, domain, subdomain, namespace):
    """Set service-specific configuration overrides"""
    from Scripts.utils.config_utils import override_service_configuration
    result = override_service_configuration(service, domain, subdomain, namespace, ctx)

    if result:
        # Show updated configuration
        click.echo(f"\nUpdated configuration for {service}:")
        click.echo(f"  FQDN: {result['fqdn']}")
        click.echo(f"  Namespace: {result['namespace']}")

@cli.command('install')
@click.option('--answers', 'answers_path', type=click.Path(exists=True, dir_okay=False),
              help='JSON file of answers (docs/DEPLOYMENT_GUIDE.md). Default: '
                   '.noah/answers.json, else questions.')
@click.option('--prepare', is_flag=True,
              help='Stop before anything is created: checks, keys and plan only.')
@click.option('--yes', is_flag=True, help='Create the machines without showing the plan first.')
@click.option('--approved-plan', default=None, metavar='SHA256',
              help='Create the machines only if this is the saved plan.')
def install_cmd(answers_path, prepare, yes, approved_plan):
    """Install NOAH from start to finish, or resume where it stopped"""
    from Scripts.installer.runner import plan_digest, run_install
    from Scripts.installer.steps import (
        SERVICES,
        TARGETS,
        Answers,
        answers_file,
        load_answers,
        save_answers,
    )

    root = Path.cwd()
    source = Path(answers_path) if answers_path else answers_file(root)
    answers = load_answers(source)
    if not source.exists():
        target = ask('Where', '--answers', type=click.Choice(TARGETS))
        existing = target == 'existing'
        answers = Answers(
            target=target,
            domain=ask('Domain', '--answers'),
            operator_cidr=ask('Your public address (<ip>/32)', '--answers'),
            node=ask('Server address for SSH', '--answers') if existing else '',
            node_ip=ask('Server public address', '--answers') if existing else '',
            garage_nodes=2 if existing else ask('Storage machines (0: no backup)', '--answers', type=int, default=2),
            port25_lifted=target == 'ovh' and agree(
                'Has OVHcloud lifted the port 25 restriction of the project?', '--answers'),
            **{name: agree(f'Deploy {name}?', '--answers', default=True) for name in SERVICES})
    errors = answers.errors()
    if errors:
        raise click.UsageError('Answers to fix:\n' + '\n'.join(f'  {k}: {v}' for k, v in errors.items()))
    save_answers(root, answers)

    def approve(plan: Path) -> bool:
        if approved_plan:
            return plan_digest(plan) == approved_plan
        return yes or agree('Create these machines? They are billed by the provider.', '--yes')

    sys.exit(run_install(root, answers, prepare=prepare, approve=approve))


@cli.command('uninstall')
@click.option('--confirm-domain', default=None, metavar='DOMAIN',
              help='The domain of the platform, instead of typing it when asked.')
def uninstall_cmd(confirm_domain):
    """Delete the machines, THEIR DATA AND BACKUPS, and the domain records"""
    from Scripts.installer.runner import recorded_domain, run_uninstall
    from Scripts.installer.steps import answers_file, deployed_target, load_answers

    root = Path.cwd()
    answers = load_answers(answers_file(root))
    target, domain = deployed_target(root, answers), recorded_domain(root, answers)
    if not target:
        raise click.ClickException(
            "No machine created by NOAH is recorded here. A server you installed yourself is "
            "reset on the server: docs/DEPLOYMENT_GUIDE.md, Tearing down.")
    if not domain:
        raise click.ClickException("No domain is recorded: use `garage infra destroy`.")
    click.echo(f"This deletes every machine of {domain} at {target}, storage included: "
               "the data AND its backups. It cannot be undone.")
    if (confirm_domain or ask('Type the domain to confirm', '--confirm-domain')) != domain:
        raise click.UsageError(f"This is not the domain of the platform ({domain}). Nothing was deleted.")
    sys.exit(run_uninstall(root, target, domain))


@cli.command('web')
@click.option('--port', default=8686, show_default=True, type=click.IntRange(1024, 65535))
@click.option('--no-browser', is_flag=True, help='Print the address only.')
def web_cmd(port, no_browser):
    """Install and watch NOAH from a browser, on this machine only"""
    from Scripts.installer.web.app import serve
    serve(Path.cwd(), port, open_browser=not no_browser)


# One command at a time on the same state, whoever starts it: this terminal,
# another one or the web interface (DESIGN.md U5).
make_exclusive(
    destroy, bootstrap, add_nodes, garage_admin_init, garage_admin_set_cloud,
    garage_deploy_cmd, garage_provision_cmd, garage_nat_cmd, garage_infra_init,
    garage_infra_plan, garage_infra_apply, garage_infra_power, garage_infra_destroy,
    init, apply_secrets, initialize, reset, gitops, publish, backup_run_cmd,
    backup_restore_cmd, clean_dns, install_cmd, uninstall_cmd, secrets.commands['rotate'],
)
make_recorded(cluster_verify, welcome_mail)

if __name__ == '__main__':
    try:
        cli()  # type: ignore
    except InsecureStoreError as e:
        # The refusal already names the cause and the remedy it needs; a stack
        # trace would only bury them. Still a non-zero exit, so callers and
        # scripts see the failure exactly as before.
        click.echo("", err=True)
        click.echo(f"❌ {e}", err=True)
        sys.exit(1)
