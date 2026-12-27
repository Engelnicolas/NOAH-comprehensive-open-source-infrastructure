"""Tests of the host-firewall role (hebergement-ovh-baremetal.md §5, §9 T1-T5).

No machine needed: the nftables template is rendered with Jinja2, the task
order is read from the role, the Services are read from gitops/.
"""

from pathlib import Path
from unittest.mock import patch

import jinja2
import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
ROLE = REPO_ROOT / "Ansible" / "roles" / "host-firewall"
OPERATOR = "203.0.113.7/32"
MAIL_PORTS = "25, 465, 587, 143, 993"


def render(operator_cidr=OPERATOR, mail=False, meet=False, nodes=("198.51.100.10",)):
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True)
    env.filters["bool"] = lambda v: str(v).lower() in ("true", "yes", "1")
    template = env.from_string((ROLE / "templates" / "noah-host.nft.j2").read_text())
    return template.render(
        operator_cidr=operator_cidr,
        host_firewall_mail=mail,
        host_firewall_meet=meet,
        host_firewall_cluster_nodes=list(nodes),
        groups={"k3s_nodes": list(nodes)},
    )


def rules(text):
    return [line.strip() for line in text.splitlines()
            if line.strip() and not line.strip().startswith("#")]


def tasks():
    return yaml.safe_load((ROLE / "tasks" / "main.yml").read_text())


def flatten(task_list):
    for task in task_list:
        yield task
        for key in ("block", "rescue", "always"):
            yield from flatten(task.get(key, []))


def index_of(task_list, predicate):
    for i, task in enumerate(task_list):
        if predicate(task):
            return i
    raise AssertionError("task not found")


# --- T1 ---------------------------------------------------------------------

class TestT1DefaultDeny:
    def test_input_chain_drops_by_default(self):
        assert "type filter hook input priority filter; policy drop;" in rules(render())

    def test_ssh_and_api_only_from_operator(self):
        lines = rules(render())
        ssh_api = [r for r in lines if "22" in r and "6443" in r]
        assert ssh_api == [f"ip saddr {OPERATOR} tcp dport {{ 22, 6443 }} accept"]

    def test_no_other_rule_opens_ssh_or_api(self):
        for rule in rules(render()):
            if rule.startswith("ip saddr " + OPERATOR):
                continue
            assert "dport 22" not in rule and "6443" not in rule, rule

    def test_web_is_open_to_all(self):
        assert "tcp dport { 80, 443 } accept" in rules(render())

    def test_own_table_without_flush_ruleset(self):
        text = render()
        assert "table inet noah_host" in text
        assert "flush ruleset" not in rules(text)

    def test_single_node_has_no_node_rule(self):
        assert not any(r.startswith("ip saddr 198.51.100.10") for r in rules(render()))

    def test_multi_node_accepts_the_other_nodes(self):
        nodes = ("198.51.100.10", "198.51.100.11", "198.51.100.12")
        lines = rules(render(nodes=nodes))
        for address in nodes:
            assert f"ip saddr {address} accept" in lines


# --- T2 ---------------------------------------------------------------------

class TestT2OperatorCidr:
    def _assert_task(self):
        return next(t for t in tasks() if "assert" in t)

    def test_role_refuses_world_and_empty(self):
        conditions = " ".join(self._assert_task()["assert"]["that"])
        assert "0.0.0.0/0" in conditions
        assert "length > 0" in conditions

    def test_assert_runs_before_anything_else(self):
        assert "assert" in tasks()[0]

    @pytest.mark.parametrize("value", [None, "", "0.0.0.0/0", "0.0.0.0/0.0.0.0", "not-an-ip"])
    def test_cli_refuses(self, value):
        import click

        import noah
        with pytest.raises(click.UsageError):
            noah._validate_operator_cidr(value)

    def test_cli_normalises_a_valid_prefix(self):
        import noah
        assert noah._validate_operator_cidr("203.0.113.7") == "203.0.113.7/32"


# --- T3 ---------------------------------------------------------------------

class TestT3MailPorts:
    def test_absent_without_stalwart(self):
        assert MAIL_PORTS not in render(mail=False)

    def test_present_with_stalwart(self):
        assert f"tcp dport {{ {MAIL_PORTS} }} accept" in rules(render(mail=True))


class TestMeetPort:
    def test_only_with_jitsi(self):
        assert not any("10000" in r or "5349" in r for r in rules(render()))
        assert {"udp dport 10000 accept", "tcp dport 5349 accept"} <= set(rules(render(meet=True)))


# --- T4 ---------------------------------------------------------------------

class TestT4RollbackOrder:
    def setup_method(self):
        self.tasks = tasks()
        self.schedule = index_of(self.tasks, lambda t: "systemd-run" in str(t.get("command", "")))
        self.load = index_of(
            self.tasks,
            lambda t: str(t.get("command", "")).strip()
            == "/usr/sbin/nft -f /etc/nftables.d/noah-host.nft.pending")

    def test_rollback_is_scheduled_before_the_rules_load(self):
        assert self.schedule < self.load

    def test_rollback_only_cancelled_after_a_new_connection(self):
        confirm = index_of(self.tasks, lambda t: "block" in t)
        cancel = index_of(self.tasks, lambda t: "rollback.timer" in str(t.get("command", ""))
                          and "stop" in str(t.get("command", "")))
        persist = index_of(self.tasks, lambda t: str(t.get("command", "")).startswith("mv "))
        assert self.load < confirm < cancel < persist
        block = self.tasks[confirm]["block"]
        assert block[0].get("meta") == "reset_connection"
        assert "wait_for_connection" in block[1]

    def test_rescue_fails_and_names_operator_cidr(self):
        rescue = next(t for t in self.tasks if "rescue" in t)["rescue"]
        assert "operator_cidr" in rescue[-1]["fail"]["msg"]

    def test_role_is_conditional_and_before_k3s(self):
        plays = yaml.safe_load((REPO_ROOT / "Ansible" / "bootstrap-k3s.yml").read_text())
        names = [r if isinstance(r, str) else r["role"] for r in plays[0]["roles"]]
        assert "host-firewall" in names
        role = next(r for r in plays[0]["roles"] if isinstance(r, dict)
                    and r.get("role") == "host-firewall")
        assert "host_firewall" in role["when"]
        later = [r if isinstance(r, str) else r["role"]
                 for play in plays[1:] for r in play["roles"]]
        assert "k3s-server-init" in later

    def test_destroy_removes_the_table(self):
        text = (REPO_ROOT / "Ansible" / "cluster-destroy.yml").read_text()
        assert "nft destroy table inet noah_host" in text


# --- T5 ---------------------------------------------------------------------

EXPOSED = {"NodePort", "LoadBalancer"}


def _service_types(node, trail=""):
    """Yield (trail, type) for every `type` under a `service`-like mapping."""
    if isinstance(node, dict):
        for key, value in node.items():
            here = f"{trail}.{key}" if trail else str(key)
            if key == "type" and isinstance(value, str) and "service" in trail.lower():
                yield here, value
            yield from _service_types(value, here)
    elif isinstance(node, list):
        for i, value in enumerate(node):
            yield from _service_types(value, f"{trail}[{i}]")


def test_t5_no_nodeport_or_loadbalancer_under_gitops():
    offenders = []
    for path in sorted((REPO_ROOT / "gitops").rglob("*.yaml")):
        for doc in yaml.safe_load_all(path.read_text()):
            if not isinstance(doc, dict):
                continue
            if doc.get("kind") == "Service" and doc.get("spec", {}).get("type") in EXPOSED:
                offenders.append(f"{path}: Service {doc['metadata']['name']}")
            values = doc.get("spec", {}).get("values") if doc.get("kind") == "HelmRelease" else None
            for trail, kind in _service_types(values or {}):
                if kind in EXPOSED:
                    offenders.append(f"{path}: {trail}={kind}")
    assert not offenders, (
        "Reachable from the Internet despite the host firewall (§5.4): " + "; ".join(offenders))


def test_t5_detects_a_nodeport(tmp_path):
    values = {"controller": {"service": {"type": "NodePort"}}}
    assert ("controller.service.type", "NodePort") in list(_service_types(values))


# --- CLI defaults -----------------------------------------------------------

class TestBootstrapFirewallDefaults:
    def _invoke(self, args, inventory_ip):
        from unittest.mock import MagicMock

        from click.testing import CliRunner

        import noah
        store = MagicMock()
        store.get_node_public_ip.return_value = inventory_ip or "198.51.100.10"
        with patch.object(noah, "cluster_bootstrap", return_value=0) as boot, \
             patch("Scripts.security.canonical_store.get_canonical_store", return_value=store), \
             patch.object(noah, "_inventory_node_ip", return_value=inventory_ip):
            result = CliRunner().invoke(noah.cli, [
                "cluster", "bootstrap", "--domain", "example.com",
                "--flux-repo", "https://github.com/example/noah.git", "--no-wait", *args])
        return result, boot

    def test_off_by_default_on_aws(self):
        result, boot = self._invoke(["--operator-cidr", OPERATOR], inventory_ip="15.236.162.82")
        assert result.exit_code == 0, result.output
        assert boot.call_args.kwargs["host_firewall"] is False
        assert boot.call_args.kwargs["operator_cidr"] == OPERATOR

    def test_operator_cidr_required_on_aws_too(self):
        """F6: the Cilium host policy needs it on every target."""
        result, boot = self._invoke([], inventory_ip="15.236.162.82")
        assert result.exit_code != 0
        assert "--operator-cidr" in result.output
        boot.assert_not_called()

    def test_on_by_default_elsewhere_and_needs_operator_cidr(self):
        result, boot = self._invoke([], inventory_ip=None)
        assert result.exit_code != 0
        assert "--operator-cidr" in result.output
        boot.assert_not_called()

    def test_on_elsewhere_with_operator_cidr(self):
        result, boot = self._invoke(["--operator-cidr", OPERATOR], inventory_ip=None)
        assert result.exit_code == 0, result.output
        assert boot.call_args.kwargs["host_firewall"] is True
        assert boot.call_args.kwargs["operator_cidr"] == OPERATOR
        assert boot.call_args.kwargs["preflight"] is True

    def test_explicit_opt_out(self):
        result, boot = self._invoke(["--no-host-firewall", "--skip-preflight",
                                     "--operator-cidr", OPERATOR], inventory_ip=None)
        assert result.exit_code == 0, result.output
        assert boot.call_args.kwargs["host_firewall"] is False
        assert boot.call_args.kwargs["preflight"] is False


def test_a_disabled_ufw_is_not_an_active_firewall():
    """ufw.service is active on a stock Ubuntu: ENABLED=yes decides."""
    from Scripts.cluster_create import preflight_utils
    role = (REPO_ROOT / "Ansible/roles/host-firewall/tasks/main.yml").read_text()
    for source in (role, Path(preflight_utils.__file__).read_text()):
        assert "'^ENABLED=yes' /etc/ufw/ufw.conf" in source
        assert "for unit in ufw" not in source
        assert "for u in ufw" not in source
