# SPDX-License-Identifier: AGPL-3.0-or-later
"""The installation as data: the answers, and the commands they lead to.

The terminal (`noah.py install`) and the web interface run this same list. Every
step is a NOAH command that can be typed by hand (DESIGN.md U1).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import sys
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

import click

from Scripts.utils.unattended import state_dir
from Scripts.utils.validation import DOMAIN, SSH_USER, validate_operator_cidr

CLOUDS = ("ovh", "aws")
TARGETS = (*CLOUDS, "existing")
SERVICES = ("nextcloud", "stalwart", "jitsi", "crowdsec")


@dataclass
class Answers:
    """Everything an installation needs to know. Never a secret."""
    target: str = ""
    domain: str = ""
    operator_cidr: str = ""
    seen_ip: str = ""            # public address observed, when the operator asked for it
    garage_nodes: int = 2        # 0: no backup
    port25_lifted: bool = False  # OVHcloud: confirmed by the operator
    node: str = ""               # existing server: address for SSH
    node_ip: str = ""            # existing server: address published in DNS
    ssh_user: str = "ubuntu"
    ssh_key: str = ""
    nextcloud: bool = True
    stalwart: bool = True
    jitsi: bool = True
    crowdsec: bool = True

    @property
    def cloud(self) -> bool:
        return self.target in CLOUDS

    def errors(self) -> dict[str, str]:
        """Field name to problem; empty when the installation can start."""
        found = {}
        if self.target not in TARGETS:
            found["target"] = f"Choose one of: {', '.join(TARGETS)}."
        if not DOMAIN.fullmatch(self.domain):
            found["domain"] = "Give a domain name, such as example.com."
        try:
            validate_operator_cidr(self.operator_cidr)
        except click.UsageError as exc:
            found["operator_cidr"] = exc.message
        if self.cloud and self.garage_nodes not in (0, 2, 3):
            found["garage_nodes"] = "Choose 0, 2 or 3 storage machines."
        if self.target == "aws" and self.garage_nodes == 0:
            found["garage_nodes"] = "The AWS target always comes with storage: choose 2 or 3."
        if self.target == "existing":
            for name in ("node", "node_ip"):
                try:
                    ipaddress.IPv4Address(getattr(self, name))
                except ValueError:
                    found[name] = "Give an IPv4 address."
            if not SSH_USER.fullmatch(self.ssh_user):
                found["ssh_user"] = "Give a Linux user name."
            if self.ssh_key and not Path(self.ssh_key).expanduser().is_file():
                found["ssh_key"] = "No such file on this machine."
        return found


def answers_file(root: Path) -> Path:
    return root / ".noah" / "answers.json"


def load_answers(path: Path) -> Answers:
    """Read an answers file; unknown names and wrong types are errors."""
    if not path.exists():
        return Answers()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise click.UsageError(f"{path} is not valid JSON: {exc}") from exc
    known = {f.name: type(f.default) for f in fields(Answers)}
    for name, value in data.items():
        if name not in known:
            raise click.UsageError(f"{path}: unknown answer `{name}`. Known: {', '.join(known)}.")
        if type(value) is not known[name]:
            raise click.UsageError(f"{path}: `{name}` must be a {known[name].__name__}.")
    return Answers(**data)


def write_private(path: Path, text: str) -> None:
    """Write a file only its owner can read, never half-written."""
    temporary = path.with_name(f".{path.name}.new")
    with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as handle:
        handle.write(text)
    temporary.replace(path)


def save_answers(root: Path, answers: Answers) -> None:
    state_dir(root)
    write_private(answers_file(root), json.dumps(asdict(answers), indent=2) + "\n")


@dataclass(frozen=True)
class Step:
    id: str
    title: str
    args: list[str]                                    # after `python3 noah.py`
    prepare: bool = False                              # harmless: runs before the review
    env: dict[str, str] = field(default_factory=dict)
    node: str = ""                                     # wait for SSH on this address first
    always: bool = False                               # cheap or a check: never skipped
    optional: bool = False                             # its failure does not stop the rest

    @property
    def command(self) -> list[str]:
        return [sys.executable, "noah.py", *self.args]


def inventory_file(root: Path, answers: Answers) -> Path:
    return root / "Infra" / answers.target / "infra-inventory.json"


def plan_file(root: Path, answers: Answers) -> Path:
    return root / ".noah" / f"{answers.target}.tfplan"


def steps_for(answers: Answers, root: Path) -> list[Step]:
    """The commands, in order. Addresses come from the inventory once it exists."""
    a = answers
    inventory = inventory_file(root, a)
    address = a.node_ip
    if a.cloud and inventory.exists():
        address = json.loads(inventory.read_text(encoding="utf-8"))["compute_node"]["public_ip"]
    ssh = [f"--ssh-user={a.ssh_user}"]
    if a.ssh_key:
        ssh.append(f"--ssh-key={Path(a.ssh_key).expanduser()}")
    login = a.node or address

    steps = []
    if a.cloud:
        target = f"--target={a.target}"
        where = [target, f"--operator-cidr={a.operator_cidr}", f"--node-count={a.garage_nodes}"]
        plan = plan_file(root, a)
        # The ports of the machine follow the applications chosen.
        ports = {"TF_VAR_mail_enabled": str(a.stalwart).lower(),
                 "TF_VAR_meet_enabled": str(a.jitsi).lower()}
        steps += [
            Step("keys", "Create the storage keys", ["garage", "admin", "init"],
                 prepare=True, always=True),
            Step("infra-init", "Prepare OpenTofu", ["garage", "infra", "init", target],
                 prepare=True, always=True),
            Step("plan", "Work out the machines", ["garage", "infra", "plan", *where, f"--out={plan}"],
                 prepare=True, env=ports),
            Step("apply", "Create the machines", ["garage", "infra", "apply", target, f"--plan={plan}"],
                 env=ports),
        ]
        if a.garage_nodes:
            source = f"--from-infra={inventory}"
            if a.target == "aws":
                steps.append(Step("garage-nat", "Connect the storage machines",
                                  ["garage", "nat", source], node=login))
            steps += [
                Step("garage-deploy", "Install the storage",
                     ["garage", "deploy", source, f"--domain={a.domain}"], node=login),
                Step("garage-provision", "Create the storage buckets", ["garage", "provision", source]),
            ]
    else:  # `cluster bootstrap` checks a cloud machine itself: it does not exist yet
        steps.append(Step("preflight", "Check the server", [
            "cluster", "preflight", f"--node={login}", f"--node-ip={address}", *ssh,
            *(["--with-stalwart"] if a.stalwart else []),
        ], prepare=True, always=True))
    choices = [f"--{'with' if getattr(a, name) else 'without'}-{name}" for name in SERVICES]
    # On AWS, setup gitops takes the address from the inventory.
    recorded = [] if a.target == "aws" else [f"--node-ip={address}"]
    reach = [] if a.target == "aws" else [f"--node={login}"]
    steps += [
        Step("gitops", "Write the configuration",
             ["setup", "gitops", f"--domain={a.domain}", *recorded, *choices], always=True),
        Step("publish", "Publish the configuration to Git", ["setup", "publish", "--yes"], always=True),
        Step("bootstrap", "Install the cluster",
             ["cluster", "bootstrap", "--no-wait", f"--domain={a.domain}",
              f"--operator-cidr={a.operator_cidr}", *reach, *ssh], node=login),
        Step("verify", "Wait for the applications",
             ["cluster", "verify", f"--domain={a.domain}", "--timeout=1800"], always=True),
    ]
    if a.stalwart:
        steps.append(Step("welcome-mail", "Send the welcome mail",
                          ["cluster", "welcome-mail", f"--domain={a.domain}"], optional=True))
    return steps


def deployed_target(root: Path, answers: Answers) -> str:
    """The provider holding machines NOAH created, "" when there is none.

    The inventory says so: a platform installed by hand has no answers. A removal
    that failed counts too: OpenTofu deletes the inventory before the machines.
    """
    unfinished = root / ".noah" / "removing"
    if unfinished.exists():
        return unfinished.read_text()
    found = [t for t in CLOUDS if (root / "Infra" / t / "infra-inventory.json").exists()]
    return answers.target if answers.target in found else found[0] if len(found) == 1 else ""


def uninstall_steps(target: str, domain: str) -> list[Step]:
    """Machines first: external-dns would create the records again while it runs."""
    return [
        # The prefix is required and checked by OpenTofu, but destroying uses
        # no address: this one is reserved for documentation.
        Step("destroy", "Delete the machines", [
            "garage", "infra", "destroy", f"--target={target}", "--operator-cidr=192.0.2.1/32",
            "--auto-approve"]),
        Step("dns", "Delete the domain records", ["cluster", "clean-dns", f"--domain={domain}", "--yes"]),
    ]


class Journal:
    """Which steps succeeded, and for which answers and machines.

    Only a memory of past runs: a different answer, a new machine or a destroyed
    cluster makes an entry worthless, and the step runs again.
    """

    def __init__(self, root: Path, answers: Answers):
        self.root, self.answers = root, answers
        self.path = root / ".noah" / "journal.json"

    def _entries(self) -> dict:
        return json.loads(self.path.read_text()) if self.path.exists() else {}

    def fingerprint(self, step: Step) -> str:
        seed = json.dumps([step.args, step.env])
        inventory = inventory_file(self.root, self.answers)
        if step.id not in ("plan", "apply"):
            seed += json.dumps([getattr(self.answers, name) for name in SERVICES])
            if inventory.exists():
                seed += inventory.read_text(encoding="utf-8")
        return hashlib.sha256(seed.encode()).hexdigest()

    def done(self, step: Step) -> bool:
        recorded = self._entries().get(step.id) == self.fingerprint(step)
        if step.id == "plan":
            apply = next(s for s in steps_for(self.answers, self.root) if s.id == "apply")
            return self.done(apply) or (recorded and plan_file(self.root, self.answers).exists())
        if step.id == "apply":
            return recorded and inventory_file(self.root, self.answers).exists()
        if step.id in ("bootstrap", "welcome-mail"):
            return recorded and cluster_deployed(self.root)
        return recorded

    def record(self, step: Step) -> None:
        state_dir(self.root)
        write_private(self.path, json.dumps({**self._entries(), step.id: self.fingerprint(step)}))

    def forget(self, *ids: str) -> None:
        if self.path.exists():
            write_private(self.path, json.dumps(
                {k: v for k, v in self._entries().items() if k not in ids}))


def fresh_store(root: Path):
    """The cluster store as it is now, or None before it exists. Not the
    singleton: a long-lived server would keep reading old values."""
    from Scripts.security.canonical_store import CanonicalSecretsStore
    folder = root / "Secrets"
    if not any((folder / name).exists()
               for name in ("canonical-secrets.enc.yaml", "canonical-secrets.yaml")):
        return None
    return CanonicalSecretsStore(root)


def cluster_deployed(root: Path) -> bool:
    store = fresh_store(root)
    return bool(store and store.is_cluster_deployed())
