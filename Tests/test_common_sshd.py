"""Tests of the sshd hardening in the common role (DESIGN.md H10).

No machine needed: the drop-in and the task order are read from the role.
"""

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
TASKS = REPO_ROOT / "Ansible" / "roles" / "common" / "tasks" / "main.yml"
DROP_IN = "/etc/ssh/sshd_config.d/10-noah-hardening.conf"


def tasks():
    return yaml.safe_load(TASKS.read_text())


def index_of(predicate):
    for i, task in enumerate(tasks()):
        if predicate(task):
            return i
    raise AssertionError("task not found")


def drop_in_task():
    return tasks()[index_of(lambda t: t.get("copy", {}).get("dest") == DROP_IN)]


def directives():
    lines = drop_in_task()["copy"]["content"].splitlines()
    pairs = [line.split(None, 1) for line in lines
             if line.strip() and not line.strip().startswith("#")]
    return {key: value for key, value in pairs}


class TestDropIn:
    def test_sorts_before_the_cloud_image_settings(self):
        # sshd keeps the first value read; Ubuntu cloud images ship
        # 50-cloudimg-settings.conf.
        assert Path(DROP_IN).name < "50-cloudimg-settings.conf"

    def test_is_validated_before_install(self):
        assert drop_in_task()["copy"]["validate"] == "/usr/sbin/sshd -t -f %s"

    def test_disables_passwords_and_root(self):
        d = directives()
        assert d["PasswordAuthentication"] == "no"
        assert d["KbdInteractiveAuthentication"] == "no"
        assert d["PermitEmptyPasswords"] == "no"
        assert d["PermitRootLogin"] == "no"

    def test_no_agent_forwarding(self):
        # Condition 3: a forwarded agent would hand the operator's keys,
        # Garage administration key included, to root on the compute node.
        assert directives()["AllowAgentForwarding"] == "no"

    def test_keeps_the_garage_jump(self):
        # `ssh -W` through the compute node is a local forward (G20,
        # deviation 6): `no` or `remote` would cut `garage deploy`.
        assert directives()["AllowTcpForwarding"] == "local"


class TestOrder:
    def test_root_connection_refused_before_the_drop_in(self):
        guard = index_of(lambda t: "ansible_user | default('') != 'root'"
                         in t.get("assert", {}).get("that", []))
        assert guard < index_of(lambda t: t.get("copy", {}).get("dest") == DROP_IN)

    def test_effective_values_checked_after_the_reload(self):
        reload = index_of(lambda t: t.get("systemd", {}).get("state") == "reloaded")
        check = index_of(lambda t: any("allowtcpforwarding local" in c
                                       for c in t.get("assert", {}).get("that", [])))
        assert reload < check
