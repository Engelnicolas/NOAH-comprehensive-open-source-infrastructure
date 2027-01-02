# SPDX-License-Identifier: AGPL-3.0-or-later
"""What already made a deployment fail, looked at before any machine is created.

Read-only. A check that cannot conclude says so (UNKNOWN) and blocks nothing.
"""

from __future__ import annotations

import configparser
import hashlib
import ipaddress
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

import click
import requests

from Scripts.installer.dns import read_records
from Scripts.installer.publish import git
from Scripts.installer.steps import Answers, fresh_store

OK, WARN, FAIL, UNKNOWN = "ok", "warn", "fail", "unknown"
TIMEOUT = 15


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    status: str
    detail: str


# --- Accounts: each raises ValueError with the reason when it does not work ---

def origin(root: Path) -> tuple[str, str, str]:
    """Host, owner and name of the repository Flux will read."""
    from Scripts.cluster_create.bootstrap_utils import _parse_git_url
    return _parse_git_url(git(root, "remote", "get-url", "origin"))


def github_token(root: Path, token: str) -> str:
    """The token must manage deploy keys: `cluster bootstrap` registers one."""
    host, owner, name = origin(root)
    if host != "github.com":
        return f"{owner}/{name}"  # another host: `cluster bootstrap` will tell
    reply = requests.get(f"https://api.github.com/repos/{owner}/{name}/keys",
                         headers={"Authorization": f"Bearer {token}",
                                  "Accept": "application/vnd.github+json"}, timeout=TIMEOUT)
    if reply.status_code == 401:
        raise ValueError("GitHub refuses this token.")
    if reply.status_code != 200:
        raise ValueError(f"The token cannot manage the deploy keys of {owner}/{name}. Give it the "
                         "`repo` scope or, for a fine-grained token, Administration: read and write.")
    return f"{owner}/{name}"


def ovh_project(client_id: str, client_secret: str, project_service: str) -> str:
    token = requests.post("https://www.ovh.com/auth/oauth2/token", timeout=TIMEOUT, data={
        "grant_type": "client_credentials", "client_id": client_id,
        "client_secret": client_secret, "scope": "all"})
    if token.status_code != 200:
        raise ValueError("OVHcloud refuses this service account.")
    project = requests.get(f"https://eu.api.ovh.com/1.0/cloud/project/{project_service}",
                           headers={"Authorization": f"Bearer {token.json()['access_token']}"},
                           timeout=TIMEOUT)
    if project.status_code != 200:
        raise ValueError("The service account works, but cannot read this project.")
    return project.json().get("description") or project_service


def _ovh_configuration() -> dict[str, str]:
    """The credentials the OpenTofu provider finds by itself: OVH_* variables,
    then ~/.ovh.conf. It reads the file even when it does not need it, and stops
    on a malformed one."""
    config = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        config.read(["/etc/ovh.conf", Path.home() / ".ovh.conf"], encoding="utf-8")
    except (configparser.Error, UnicodeDecodeError):  # its message would quote the file
        raise ValueError("~/.ovh.conf is not in the format OVHcloud expects ([default], then [ovh-eu]), and "
                         "OpenTofu stops on it. Correct it, or move it away if the service account is "
                         "recorded here.") from None
    section = config["ovh-eu"] if config.has_section("ovh-eu") else {}
    return {name: os.environ.get(f"OVH_{name.upper()}") or section.get(name, "")
            for name in ("client_id", "client_secret", "application_key", "application_secret", "consumer_key")}


def ovh_account(recorded: dict[str, str]) -> str:
    """The credentials OpenTofu will use, tried the way it uses them."""
    found = _ovh_configuration()
    project = recorded.get("project_service") or os.environ.get("TF_VAR_project_id", "")
    if not project:
        raise ValueError("The Public Cloud project is unknown. Record a service account and the project ID "
                         "on the Accounts screen, or set TF_VAR_project_id.")
    account = recorded if recorded.get("client_id") else found
    if account["client_id"]:
        return ovh_project(account["client_id"], account["client_secret"], project)
    if not found["consumer_key"]:
        raise ValueError("No OVHcloud credentials. Record a service account on the Accounts screen.")
    # An API key: the provider starts with this same call.
    url = "https://eu.api.ovh.com/1.0/auth/details"
    now = requests.get("https://eu.api.ovh.com/1.0/auth/time", timeout=TIMEOUT).text
    signed = "+".join([found["application_secret"], found["consumer_key"], "GET", url, "", now])
    reply = requests.get(url, timeout=TIMEOUT, headers={
        "X-Ovh-Application": found["application_key"], "X-Ovh-Consumer": found["consumer_key"],
        "X-Ovh-Timestamp": now,
        # The signature OVHcloud defines, not a choice.
        "X-Ovh-Signature": "$1$" + hashlib.sha1(signed.encode(), usedforsecurity=False).hexdigest()})
    if reply.status_code in (400, 401, 403):
        raise ValueError("OVHcloud refuses the API key of ~/.ovh.conf: expired, or without the rights. "
                         "A service account, recorded on the Accounts screen, does not expire.")
    reply.raise_for_status()
    return project


def aws_account(access_key_id: str, secret_access_key: str, region: str) -> str:
    if not shutil.which("aws"):
        raise ValueError("The aws command is needed to test these keys, and is not installed.")
    result = subprocess.run(
        ["aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"],
        capture_output=True, text=True, timeout=30, check=False,
        env={**{k: v for k, v in os.environ.items() if not k.startswith("AWS_")},
             "AWS_ACCESS_KEY_ID": access_key_id, "AWS_SECRET_ACCESS_KEY": secret_access_key,
             "AWS_REGION": region or "eu-west-3"})
    if result.returncode:
        raise ValueError("AWS refuses these keys.")
    return result.stdout.strip()


# --- This machine ------------------------------------------------------------

_TOOLS = {
    "git": ["--version"], "ssh": ["-V"], "kubectl": ["version", "--client"],
    "sops": ["--version"], "age": ["--version"], "ansible-playbook": ["--version"],
    "tofu": ["version"],
}


def workstation(root: Path) -> list[Check]:
    checks = []
    for name, args in _TOOLS.items():
        if not shutil.which(name):
            only_cloud = " Needed to create machines, not on an existing server." if name == "tofu" else ""
            checks.append(Check(name, name, WARN if only_cloud else FAIL, f"Not installed.{only_cloud}"))
            continue
        result = subprocess.run([name, *args], capture_output=True, text=True, timeout=30, check=False)
        checks.append(Check(name, name, OK, (result.stdout or result.stderr).strip().partition("\n")[0]))
    for file, title in (("Age/keys.txt", "Cluster key"), ("Age/garage-admin.txt", "Storage key")):
        present = (root / file).exists()
        checks.append(Check(file, title, OK if present else FAIL, file if present else "Not created yet."))
    return checks


# --- Before spending ---------------------------------------------------------

def check_repository(root: Path) -> Check:
    title = "Git repository"
    try:
        _, owner, name = origin(root)
        branch = git(root, "rev-parse", "--abbrev-ref", "HEAD")
        if branch != "main":
            return Check("repository", title, FAIL, f"On branch {branch}: the cluster reads main.")
        git(root, "push", "--dry-run", "origin", "HEAD:main")
    except (click.ClickException, ValueError) as exc:
        return Check("repository", title, FAIL,
                     f"This machine cannot push to it. Each installation needs its own repository. {exc}")
    return Check("repository", title, OK, f"{owner}/{name} accepts your pushes.")


def check_flux_access(root: Path, token: bool) -> Check:
    """Flux reads the repository with a key of its own, which a token registers."""
    from Scripts.cluster_create.bootstrap_utils import _key_is_accepted_by_remote
    title, key = "Repository access for the cluster", root / "Age" / "flux-deploy-key"
    if token:
        return Check("flux", title, OK, "A token is there to register the cluster's key.")
    try:
        if key.exists() and _key_is_accepted_by_remote(git(root, "remote", "get-url", "origin"), key):
            return Check("flux", title, OK, "The cluster's key is already registered.")
    except click.ClickException:
        pass
    return Check("flux", title, FAIL, "Give the GitHub token (terminal: the GITHUB_TOKEN variable). "
                                      "It is not kept on disk.")


def published_records(answers: Answers) -> set[tuple[str, str]]:
    """The (type, name) pairs NOAH creates in the zone."""
    hosts = ["auth", "headlamp", "cilium"]
    hosts += [host for host, wanted in (("nextcloud", answers.nextcloud), ("mail", answers.stalwart),
                                        ("mta-sts", answers.stalwart), ("meet", answers.jitsi)) if wanted]
    records = {("A", f"{host}.{answers.domain}") for host in hosts}
    if answers.stalwart:
        records |= {("MX", answers.domain), ("TXT", answers.domain), ("TXT", f"_dmarc.{answers.domain}")}
    return records


def conflicting_records(existing: list[dict], answers: Answers) -> list[str]:
    """Records NOAH wants to create but does not own: external-dns leaves them alone.

    It marks its own with a TXT record named `<type>-edns.<name>`.
    """
    names = {r["name"] for r in existing if r["type"] == "TXT"}
    wanted = published_records(answers)
    conflicts = set()
    for record in existing:
        kind, name = record["type"], record["name"]
        if f"{kind.lower()}-edns.{name}" in names:
            continue
        if kind == "TXT" and name == answers.domain and "v=spf1" not in record["content"]:
            continue  # site verifications and the like live beside SPF
        if (kind, name) in wanted or (kind in ("AAAA", "CNAME") and ("A", name) in wanted):
            conflicts.add(f"{kind} {name}")
    return sorted(conflicts)


def check_dns(root: Path, answers: Answers) -> Check:
    title = "Domain"
    store = fresh_store(root)
    token = store.get_service_secrets("cloudflare").get("api_token") if store else None
    if not token:
        return Check("dns", title, FAIL, "No Cloudflare token recorded.")
    try:
        _, existing = read_records(token, answers.domain)
    except ValueError as exc:
        return Check("dns", title, FAIL, str(exc))
    except requests.RequestException:
        return Check("dns", title, UNKNOWN, "Cloudflare does not answer.")
    conflicts = conflicting_records(existing, answers)
    if conflicts:
        return Check("dns", title, FAIL, "Records already there, which NOAH will not replace. Delete "
                                         f"them in Cloudflare if nothing uses them: {', '.join(conflicts)}.")
    return Check("dns", title, OK, f"{answers.domain} is ready.")


def check_operator(answers: Answers) -> Check:
    title = "Your address"
    if not answers.seen_ip:
        return Check("operator", title, WARN,
                     f"{answers.operator_cidr} was not compared with the address seen from outside.")
    if ipaddress.IPv4Address(answers.seen_ip) in ipaddress.IPv4Network(answers.operator_cidr, strict=False):
        return Check("operator", title, OK, f"{answers.seen_ip} may reach SSH and the Kubernetes API.")
    return Check("operator", title, FAIL,
                 f"You are seen as {answers.seen_ip}, outside {answers.operator_cidr}: "
                 "you would be locked out.")


def check_cloud(root: Path, answers: Answers) -> Check:
    from Scripts.garage.admin_store import GarageAdminStore, get_cloud_credentials
    title = "Provider account"
    if not shutil.which("tofu"):
        return Check("cloud", title, FAIL, "OpenTofu (tofu) is not installed.")
    recorded = (get_cloud_credentials(GarageAdminStore(root), answers.target)
                if (root / "Secrets" / "garage-admin.enc.yaml").exists() else {})
    if answers.target == "ovh":
        try:
            return Check("cloud", title, OK, f"OVHcloud accepts the credentials: {ovh_account(recorded)}.")
        except ValueError as exc:
            return Check("cloud", title, FAIL, str(exc))
        except requests.RequestException:
            return Check("cloud", title, UNKNOWN, "OVHcloud does not answer.")
    if not recorded:
        return Check("cloud", title, WARN, "No credentials recorded: those of your shell will be used.")
    return Check("cloud", title, OK, "Credentials recorded.")


def before_spending(root: Path, answers: Answers, token: bool | None = None) -> list[Check]:
    if token is None:
        token = bool(os.environ.get("GITHUB_TOKEN") or os.environ.get("GIT_TOKEN"))
    checks = [check_repository(root), check_flux_access(root, token), check_dns(root, answers), check_operator(answers)]
    if answers.cloud:
        checks.append(check_cloud(root, answers))
        if not list(Path.home().glob(".ssh/id_ed25519.pub")) and not os.environ.get("TF_VAR_compute_ssh_public_key"):
            checks.append(Check("ssh", "SSH key", FAIL,
                                "~/.ssh/id_ed25519.pub is missing. Create it: ssh-keygen -t ed25519"))
    if answers.target == "ovh" and not answers.port25_lifted:
        checks.append(Check("port25", "Port 25 at OVHcloud", FAIL,
                            "Ask support to lift the outbound port 25 restriction of the project, then "
                            "confirm it. Until then OVHcloud refuses the firewall rules of the machine."))
    if answers.cloud and answers.garage_nodes == 0:
        checks.append(Check("backups", "Backups", WARN, "No storage machine: this platform has NO BACKUP."))
    if answers.target == "existing":
        checks.append(Check("backups", "Backups", WARN,
                            "NOAH sets up no storage on an existing server: NO BACKUP until you add Garage."))
    return checks


def public_ip() -> str:
    """The address the Internet sees this machine at. Asks Cloudflare, on request only."""
    reply = requests.get("https://1.1.1.1/cdn-cgi/trace", timeout=TIMEOUT)
    reply.raise_for_status()
    return str(ipaddress.IPv4Address(
        dict(line.split("=", 1) for line in reply.text.splitlines() if "=" in line)["ip"]))
