# SPDX-License-Identifier: AGPL-3.0-or-later
"""The installer engine (DESIGN.md U): steps, resumption, lock, checks, export."""
import json
import os
import pty
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import click
import pytest
from click.testing import CliRunner

import noah
from Scripts.backup import backup_ops
from Scripts.installer import checks, dns, escrow, publish, runner
from Scripts.installer.jobs import Busy, Jobs, Masker
from Scripts.installer.steps import (
    TARGETS,
    Answers,
    Journal,
    load_answers,
    plan_file,
    save_answers,
    steps_for,
    uninstall_steps,
)
from Scripts.utils import history, unattended

REPO = Path(__file__).resolve().parents[1]
STUB = '''import json, os, pathlib, sys
args = sys.argv[1:]
with open("calls", "a") as f: f.write(" ".join(args) + "\\n")
for a in args:
    if a.startswith("--out="):
        p = pathlib.Path(a[6:]); p.write_text("plan"); p.with_suffix(".json").write_text("[]")
if args[:3] == ["garage", "infra", "apply"]:
    pathlib.Path("Infra/ovh").mkdir(parents=True, exist_ok=True)
    pathlib.Path("Infra/ovh/infra-inventory.json").write_text(json.dumps({"compute_node": {"public_ip": "198.51.100.9"}}))
broken = pathlib.Path("broken")
sys.exit(1 if broken.exists() and broken.read_text() in " ".join(args) else 0)
'''


def answers(target="ovh", **changes) -> Answers:
    node = {"node": "203.0.113.9", "node_ip": "203.0.113.9"} if target == "existing" else {}
    return Answers(**{"target": target, "domain": "example.com", "operator_cidr": "192.0.2.4/32",
                      "port25_lifted": True, **node, **changes})


@pytest.fixture
def root(tmp_path, monkeypatch):
    (tmp_path / "noah.py").write_text(STUB)
    for folder in ("Scripts", "Ansible"):  # what noah.py looks for in its directory
        (tmp_path / folder).mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PYTHONPATH", str(REPO))
    for name in ("NOAH_LOCK_HELD", "NOAH_EVENTS", "NOAH_NON_INTERACTIVE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(runner, "before_spending", lambda *_: [])
    monkeypatch.setattr(runner, "wait_for_ssh", lambda *_: True)
    return tmp_path


def calls(root) -> list[str]:
    path = root / "calls"
    lines = path.read_text().splitlines() if path.exists() else []
    path.unlink(missing_ok=True)
    return lines


class TestSteps:
    @pytest.mark.parametrize("target", TARGETS)
    def test_every_step_is_a_command_noah_accepts(self, target, tmp_path):
        """A renamed option must fail here, not in the middle of an installation."""
        if target != "existing":
            folder = tmp_path / "Infra" / target
            folder.mkdir(parents=True)
            (folder / "infra-inventory.json").write_text('{"compute_node": {"public_ip": "198.51.100.9"}}')
        plan_file(tmp_path, answers(target)).parent.mkdir()
        plan_file(tmp_path, answers(target)).touch()
        for step in steps_for(answers(target), tmp_path):
            command, args = noah.cli, list(step.args)
            context = click.Context(command)
            while isinstance(command, click.Group):
                _, command, args = command.resolve_command(context, args)
            command.make_context(step.id, args, parent=context)

    def test_answers_reject_what_would_reach_a_command(self):
        bad = answers("existing", domain="a.com --x", node="-oProxyCommand=x", ssh_user="-x")
        assert {"domain", "node", "ssh_user"} <= set(bad.errors())
        assert "garage_nodes" in answers("aws", garage_nodes=0).errors()

    def test_unknown_or_mistyped_answer_is_an_error(self, tmp_path):
        for text in ('{"domian": "x"}', '{"garage_nodes": "2"}', "nope"):
            (tmp_path / "a.json").write_text(text)
            with pytest.raises(click.UsageError):
                load_answers(tmp_path / "a.json")


class TestRunner:
    def test_prepare_creates_nothing(self, root):
        assert runner.run_install(root, answers(), prepare=True, approve=lambda _: pytest.fail()) == 0
        assert [c.split(" --")[0] for c in calls(root)] == [
            "garage admin init", "garage infra init", "garage infra plan"]

    def test_refused_plan_stops_before_apply(self, root):
        assert runner.run_install(root, answers(), approve=lambda _: False) == runner.NOT_APPROVED
        assert not any("apply" in c for c in calls(root))

    def test_resumes_at_the_failed_step(self, root):
        (root / "broken").write_text("garage deploy")
        assert runner.run_install(root, answers(), approve=lambda _: True) == 1
        assert calls(root)[-1].startswith("garage deploy")
        (root / "broken").unlink()
        assert runner.run_install(root, answers(), approve=lambda _: pytest.fail()) == 0
        again = calls(root)
        assert not any("infra plan" in c or "infra apply" in c for c in again)
        assert any(c.startswith("cluster bootstrap") and "198.51.100.9" in c for c in again)

    def test_failed_apply_needs_a_new_plan(self, root):
        (root / "broken").write_text("infra apply")
        assert runner.run_install(root, answers(), approve=lambda _: True) == 1
        assert not plan_file(root, answers()).exists()
        calls(root)
        assert runner.run_install(root, answers(), approve=lambda _: False) == runner.NOT_APPROVED
        assert any("infra plan" in c for c in calls(root))

    def test_changed_answer_makes_a_new_plan(self, root):
        runner.run_install(root, answers(), prepare=True, approve=None)
        journal = Journal(root, answers(garage_nodes=3))
        plan = next(s for s in steps_for(answers(garage_nodes=3), root) if s.id == "plan")
        assert not journal.done(plan)

    def test_blocked_check_runs_nothing(self, root, monkeypatch):
        monkeypatch.setattr(runner, "before_spending",
                            lambda *_: [checks.Check("dns", "Domain", checks.FAIL, "x")])
        assert runner.run_install(root, answers(), approve=lambda _: True) == 1
        assert calls(root) == []


class TestOvhAccount:
    """Tried before OpenTofu, which only says "This call has not been granted"."""
    KEY = "[default]\nendpoint=ovh-eu\n[ovh-eu]\napplication_key=a\napplication_secret=b\nconsumer_key=c\n"
    ACCOUNT = "; a note\n[default]\nendpoint=ovh-eu\n[ovh-eu]\nclient_id=i\nclient_secret=s%\n"

    @pytest.fixture
    def check(self, tmp_path, monkeypatch):
        for name in [n for n in os.environ if n.startswith("OVH_")]:
            monkeypatch.delenv(name)
        monkeypatch.delenv("TF_VAR_project_id", raising=False)
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setattr(checks.shutil, "which", lambda _: "tofu")
        seen = []

        def run(config="", project="", status=200, recorded=None):
            (tmp_path / ".ovh.conf").write_text(config)
            if project:
                monkeypatch.setenv("TF_VAR_project_id", project)
            if recorded:
                (tmp_path / "Secrets").mkdir()
                (tmp_path / "Secrets/garage-admin.enc.yaml").touch()
                monkeypatch.setattr("Scripts.garage.admin_store.GarageAdminStore", lambda _: None)
                monkeypatch.setattr("Scripts.garage.admin_store.get_cloud_credentials", lambda *_: recorded)

            def get(url, **_):
                if status is None:
                    raise checks.requests.ConnectionError
                reply = checks.requests.Response()
                reply.status_code, reply._content = (200, b"1") if url.endswith("/time") else (status, b"{}")
                return reply
            monkeypatch.setattr(checks.requests, "get", get)
            monkeypatch.setattr(checks, "ovh_project", lambda *given: seen.append(given) or "My project")
            return checks.check_cloud(tmp_path, answers("ovh")), seen
        return run

    @pytest.mark.parametrize("config, project, status, expected, said", (
        (KEY, "", 200, checks.FAIL, "project is unknown"),
        ("", "p", 200, checks.FAIL, "No OVHcloud credentials"),
        ("Service account\nclient s3cret\n", "p", 200, checks.FAIL, "not in the format"),
        (KEY, "p", 403, checks.FAIL, "refuses the API key"),
        (KEY, "p", None, checks.UNKNOWN, "does not answer"),
        (KEY, "p", 503, checks.UNKNOWN, "does not answer"),
        (KEY, "p", 200, checks.OK, "accepts"),
    ))
    def test_credentials_of_the_shell(self, check, config, project, status, expected, said):
        result, _ = check(config, project, status)
        assert result.status == expected
        assert said in result.detail
        assert "s3cret" not in result.detail

    def test_service_account_of_the_file(self, check):
        result, seen = check(self.ACCOUNT, "p")
        assert result.status == checks.OK
        assert seen == [("i", "s%", "p")]

    def test_recorded_account_comes_first(self, check):
        recorded = {"client_id": "r", "client_secret": "t", "project_service": "q"}
        result, seen = check(self.ACCOUNT, "p", recorded=recorded)
        assert result.status == checks.OK
        assert seen == [("r", "t", "q")]

    def test_malformed_file_blocks_even_a_recorded_account(self, check):
        """OpenTofu stops on it all the same."""
        recorded = {"client_id": "r", "client_secret": "t", "project_service": "q"}
        result, seen = check("Service account\n", recorded=recorded)
        assert result.status == checks.FAIL
        assert seen == []


class TestUnattended:
    def test_question_becomes_an_error_naming_the_option(self, monkeypatch):
        monkeypatch.setenv("NOAH_NON_INTERACTIVE", "1")
        with pytest.raises(click.UsageError, match="--domain"):
            unattended.ask("Domain", "--domain")
        with pytest.raises(click.UsageError, match="--yes"):
            unattended.agree("Sure?", "--yes")

    def test_second_command_is_refused(self, root):
        script = ("import time,pathlib;from Scripts.utils.unattended import exclusive\n"
                  "with exclusive(pathlib.Path('.'),'garage deploy'):\n print('in',flush=True);time.sleep(30)")
        other = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, text=True)
        try:
            other.stdout.readline()
            assert "garage deploy" in unattended.lock_holder(root)
            with pytest.raises(click.ClickException, match="garage deploy"), \
                    unattended.exclusive(root, "x"):
                pass
            with pytest.raises(Busy):
                Jobs(root).start("x", ["true"])
        finally:
            other.kill()
            other.wait()
        assert unattended.lock_holder(root) is None

    def test_interrupted_command_finishes(self, root):
        """OpenTofu must record what it created: one Ctrl-C, no kill."""
        child = "import time\ntry: print('in',flush=True); time.sleep(30)\nexcept KeyboardInterrupt: time.sleep(1.5); open('clean','w')"
        script = ("import signal,sys;from Scripts.utils.unattended import run_to_completion\n"
                  # Ignored when the tests themselves run in the background of a shell.
                  "signal.signal(signal.SIGINT, signal.default_int_handler)\n"
                  f"run_to_completion([sys.executable,'-c',{child!r}])")
        process = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, text=True,
                                   start_new_session=True)
        process.stdout.readline()
        os.killpg(process.pid, signal.SIGINT)
        assert process.wait(10) == 130
        assert (root / "clean").exists()


def finished(jobs: Jobs, job_id: str) -> dict:
    for _ in range(150):
        job = jobs.get(job_id)
        if job["state"] != "running":
            return job
        time.sleep(0.1)
    raise AssertionError("still running")


class TestJobs:
    SECRET = "S3cr3t-value-1234"

    @pytest.fixture
    def store(self, root, monkeypatch):
        (root / "Secrets").mkdir()
        monkeypatch.setenv("NOAH_DISABLE_SOPS", "true")
        monkeypatch.setenv("NOAH_ENVIRONMENT", "development")
        from Scripts.security.canonical_store import CanonicalSecretsStore
        store = CanonicalSecretsStore(root)
        store.data.setdefault("services", {})["authentik"] = {
            "bootstrap_password": {"value": self.SECRET, "version": 1},
            "key": {"value": "-----BEGIN-----\nAAAABBBBCCCC\n-----END-----", "version": 1},
            "oidc_client_id": {"value": "nextcloud", "version": 1}}
        store.save()

    def test_no_known_secret_reaches_the_log(self, root, store):
        code = (f"import json;print('\\x1b[31mpw {self.SECRET} nextcloud');print('AAAABBBBCCCC');"
                "import os;print(os.environ['GITHUB_TOKEN']);print('AGE-SECRET-KEY-1ABC');"
                f"print('::noah:: '+json.dumps({{'event':'error','detail':'{self.SECRET}'}}))")
        jobs = Jobs(root)
        job = jobs.start("test", [sys.executable, "-c", code], {"GITHUB_TOKEN": "ghp_planted_token"})
        assert finished(jobs, job)["state"] == "done"
        folder = jobs.folder / job
        for path in folder.iterdir():
            assert path.stat().st_mode & 0o077 == 0 or path.name == "alive"
            for secret in (self.SECRET, "AAAABBBBCCCC", "ghp_planted_token", "AGE-SECRET-KEY-1ABC"):
                if path.name != "job.json":
                    assert secret not in path.read_text()
        assert "pw •••••• nextcloud" in jobs.log(job)[0]
        assert jobs.events(job)[0]["detail"] == "••••••"

    def test_secret_created_during_the_job_is_hidden(self, root, store):
        masker = Masker(root, {})
        masker.refresh()
        path = root / "Secrets" / "canonical-secrets.yaml"
        path.write_text(path.read_text().replace(self.SECRET, "Brand-new-value-9"))
        os.utime(path, (1, 1))
        masker.refresh()
        assert masker.mask("Brand-new-value-9") == "••••••"

    def test_cancel_interrupts_once_and_waits(self, root):
        code = ("import time\nprint('in',flush=True)\ntry: time.sleep(30)\n"
                "except KeyboardInterrupt: time.sleep(1); print('state saved'); raise SystemExit(130)")
        jobs = Jobs(root)
        job = jobs.start("test", [sys.executable, "-c", code])
        while "in" not in jobs.log(job)[0]:
            time.sleep(0.05)
        jobs.cancel(job)
        jobs.cancel(job)
        assert finished(jobs, job)["state"] == "cancelled"
        assert "state saved" in jobs.log(job)[0]

    def test_killed_supervisor_reads_as_interrupted(self, root):
        jobs = Jobs(root)
        job = jobs.start("test", [sys.executable, "-c", "import time; time.sleep(30)"])
        found = subprocess.run(["pgrep", "-f", f"installer.jobs {jobs.folder / job}"],
                               capture_output=True, text=True, check=True)
        os.killpg(int(found.stdout.split()[0]), signal.SIGKILL)
        assert finished(jobs, job)["state"] == "interrupted"


class TestChecks:
    def record(self, kind, name, content=""):
        return {"type": kind, "name": name, "content": content}

    def test_leftover_records_conflict_unless_owned(self):
        existing = [self.record("TXT", "example.com", '"v=spf1 -all"'),
                    self.record("TXT", "example.com", "google-site-verification=x"),
                    self.record("TXT", "_dmarc.example.com", "v=DMARC1"),
                    self.record("CNAME", "auth.example.com"), self.record("A", "www.example.com"),
                    self.record("A", "mail.example.com"), self.record("TXT", "a-edns.mail.example.com")]
        assert checks.conflicting_records(existing, answers()) == [
            "CNAME auth.example.com", "TXT _dmarc.example.com", "TXT example.com"]
        assert checks.conflicting_records(existing, answers(stalwart=False)) == ["CNAME auth.example.com"]

    def test_no_token_and_no_registered_key_blocks(self, tmp_path):
        """The failure would otherwise come after the machines are created."""
        assert checks.check_flux_access(tmp_path, token=False).status == checks.FAIL
        assert checks.check_flux_access(tmp_path, token=True).status == checks.OK

    def test_operator_address(self):
        assert checks.check_operator(answers(seen_ip="192.0.2.4")).status == checks.OK
        assert checks.check_operator(answers(seen_ip="192.0.2.5")).status == checks.FAIL
        assert checks.check_operator(answers()).status == checks.WARN


@pytest.fixture
def repo(tmp_path):
    def git(*args, cwd=tmp_path / "work"):
        subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)
    git("init", "-q", "--bare", "-b", "main", "origin.git", cwd=tmp_path)
    git("clone", "-q", "origin.git", "work", cwd=tmp_path)
    work = tmp_path / "work"
    git("checkout", "-q", "-B", "main")
    git("config", "user.email", "test@example.com")
    git("config", "user.name", "Test")
    git("config", "commit.gpgsign", "false")
    (work / "gitops").mkdir()
    (work / "gitops/a.yaml").write_text("a: 1\n")
    (work / "other.txt").write_text("x\n")
    git("add", ".")
    git("commit", "-q", "-m", "first")
    git("push", "-q", "-u", "origin", "main")
    return work


class TestPublish:
    def test_only_gitops_leaves(self, repo):
        (repo / "gitops/a.yaml").write_text("a: 2\n")
        (repo / "other.txt").write_text("private\n")
        subprocess.run(["git", "add", "other.txt"], cwd=repo, check=True)
        publish.publish_gitops(repo, yes=True)
        assert publish.git(repo, "diff", "--name-only", "HEAD~1", "origin/main") == "gitops/a.yaml"
        assert publish.git(repo, "show", "origin/main:other.txt") == "x"

    def test_clear_secret_is_refused(self, repo):
        (repo / "gitops/s.enc.yaml").write_text("password: x\n")
        with pytest.raises(click.ClickException, match="s.enc.yaml"):
            publish.publish_gitops(repo, yes=True)
        assert publish.git(repo, "log", "--oneline").count("\n") == 0

    def test_other_branch_is_refused(self, repo):
        publish.git(repo, "checkout", "-q", "-b", "x")
        with pytest.raises(click.ClickException, match="main"):
            publish.publish_gitops(repo, yes=True)


@pytest.mark.skipif(not shutil.which("age"), reason="age is not installed")
def test_exported_keys_open_with_age_alone(tmp_path):
    root = tmp_path / "root"
    (root / "Age").mkdir(parents=True)
    (root / "Age/keys.txt").write_text("AGE-SECRET-KEY-FAKE")
    output = tmp_path / "keys.age"
    with pytest.raises(click.UsageError):
        escrow.export_keys(root, "cluster", output, "short")
    (root / "Age/garage-admin.txt").write_text("other domain")
    names = escrow.export_keys(root, "cluster", output, "a long passphrase")
    assert "Age/keys.txt" in names and "Age/garage-admin.txt" not in names
    assert b"FAKE" not in output.read_bytes()
    assert output.stat().st_mode & 0o077 == 0
    child, terminal = pty.fork()  # age asks on a terminal only
    if child == 0:
        os.execvp("age", ["age", "-d", "-o", str(tmp_path / "out.tar"), str(output)])
    os.write(terminal, b"a long passphrase\n")
    assert os.waitpid(child, 0)[1] == 0
    assert b"AGE-SECRET-KEY-FAKE" in (tmp_path / "out.tar").read_bytes()


@pytest.mark.skipif(not shutil.which("tofu"), reason="tofu is not installed")
def test_saved_plan_applies_with_enforced_encryption(root, monkeypatch):
    """QU2: exactly the plan shown is applied, and neither file is readable."""
    header = (REPO / "Infra/ovh/main.tf").read_text()
    block = header[header.index("  encryption {"):header.index("# Credentials come from")]
    folder = root / "Infra" / "ovh"
    folder.mkdir(parents=True)
    (folder / "main.tf").write_text(
        "terraform {\n" + block + 'variable "state_passphrase" { sensitive = true }\n'
        + "".join(f'variable "{v}" {{ default = "" }}\n' for v in (
            "operator_cidr", "node_count", "compute_ssh_public_key", "garage_ssh_public_key"))
        + 'resource "terraform_data" "machine" { input = "clear-text-marker" }\n')
    monkeypatch.setattr("Scripts.garage.admin_store.require_admin_identity", lambda *_: None)
    monkeypatch.setattr("Scripts.garage.admin_store.get_admin_store", lambda *_: None)
    monkeypatch.setattr("Scripts.garage.admin_store.tofu_environment",
                        lambda *_, **__: {"TF_VAR_state_passphrase": "0123456789abcdef"})
    monkeypatch.setattr(noah, "_ssh_public_keys", lambda *_: {})
    monkeypatch.setattr(noah, "_infra_vars", lambda *_: [])

    def run(*args):
        return CliRunner().invoke(noah.cli, ["garage", "infra", *args, "--target=ovh"])

    started = run("init")
    assert started.exit_code == 0, started.output
    plan = root / "saved.tfplan"
    assert run("plan", "--operator-cidr=192.0.2.4/32", f"--out={plan}").exit_code == 0
    assert runner.read_plan(plan) == [
        {"action": "create", "type": "terraform_data", "address": "terraform_data.machine"}]
    assert run("apply", f"--plan={plan}").exit_code == 0
    assert b"clear-text-marker" not in plan.read_bytes()
    assert "clear-text-marker" not in (folder / "terraform.tfstate").read_text()


def test_approval_is_tied_to_the_plan(root):
    save_answers(root, answers())
    plan_file(root, answers()).write_text("plan")
    runner_cli = CliRunner()
    refused = runner_cli.invoke(noah.cli, ["install", "--approved-plan=" + "0" * 64])
    assert refused.exit_code == runner.NOT_APPROVED
    digest = runner.plan_digest(plan_file(root, answers()))
    assert runner_cli.invoke(noah.cli, ["install", f"--approved-plan={digest}"]).exit_code == 0
    assert json.loads((root / ".noah/journal.json").read_text())["apply"]


class TestRemoval:
    @staticmethod
    def zone():
        mark = '"heritage=external-dns,external-dns/owner=noah,external-dns/resource=x"'
        rows = [("A", "auth.example.com", "1.2.3.4"), ("TXT", "a-edns.auth.example.com", mark),
                ("TXT", "example.com", '"v=spf1 mx -all"'), ("TXT", "txt-edns.example.com", mark),
                ("TXT", "example.com", '"google-site-verification=x"'),
                ("A", "www.example.com", "5.6.7.8"),
                ("A", "blog.example.com", "5.6.7.8"),
                ("TXT", "a-edns.blog.example.com", mark.replace("owner=noah", "owner=other")),
                ("A", "auth.other-example.com", "1.1.1.1"), ("TXT", "a-edns.auth.other-example.com", mark)]
        return [{"id": str(n), "type": t, "name": name, "content": c} for n, (t, name, c) in enumerate(rows)]

    def test_only_records_marked_by_noah_are_deleted(self):
        owned = dns.owned_records(self.zone(), "example.com")
        assert [(r["type"], r["name"]) for r in owned] == [
            ("A", "auth.example.com"), ("TXT", "example.com"),
            ("TXT", "a-edns.auth.example.com"), ("TXT", "txt-edns.example.com")]
        assert "google" not in str(owned)

    def test_marks_follow_the_configuration_of_external_dns(self):
        values = (REPO / "gitops/infrastructure/external-dns/helmrelease.yaml").read_text()
        assert 'txtPrefix: "%{record_type}-edns."' in values and "txtOwnerId: noah" in values

    @pytest.fixture
    def deployed(self, root):
        (root / "Infra/ovh").mkdir(parents=True)
        (root / "Infra/ovh/infra-inventory.json").write_text("{}")
        save_answers(root, answers())
        return root

    @pytest.mark.parametrize("typed", ("other.com", ""))
    def test_wrong_domain_deletes_nothing(self, deployed, typed):
        result = CliRunner().invoke(noah.cli, ["uninstall", f"--confirm-domain={typed}"])
        assert result.exit_code != 0 and calls(deployed) == []

    def test_records_go_after_the_machines(self, deployed):
        (deployed / ".noah/journal.json").write_text("{}")
        result = CliRunner().invoke(noah.cli, ["uninstall", "--confirm-domain=example.com"])
        assert result.exit_code == 0, result.output
        assert [c.split(" --")[0] for c in calls(deployed)] == ["garage infra destroy", "cluster clean-dns"]
        assert not (deployed / ".noah/journal.json").exists() and (deployed / ".noah/answers.json").exists()

    def test_failed_destroy_keeps_the_records(self, deployed):
        (deployed / "broken").write_text("infra destroy")
        command = ["uninstall", "--confirm-domain=example.com"]
        assert CliRunner().invoke(noah.cli, command).exit_code == 1
        assert not any("clean-dns" in c for c in calls(deployed))
        # OpenTofu deletes the inventory first: what is left must still be reachable.
        (deployed / "Infra/ovh/infra-inventory.json").unlink()
        (deployed / "broken").unlink()
        assert CliRunner().invoke(noah.cli, command).exit_code == 0
        assert "--target=ovh" in calls(deployed)[0]
        assert CliRunner().invoke(noah.cli, command).exit_code == 1  # nothing left

    def test_nothing_recorded_nothing_deleted(self, root):
        save_answers(root, answers("existing"))
        result = CliRunner().invoke(noah.cli, ["uninstall", "--confirm-domain=example.com"])
        assert result.exit_code == 1 and calls(root) == []

    def test_steps_are_commands_noah_accepts(self):
        for step in uninstall_steps("ovh", "example.com"):
            command, args, context = noah.cli, list(step.args), click.Context(noah.cli)
            while isinstance(command, click.Group):
                _, command, args = command.resolve_command(context, args)
            command.make_context(step.id, args, parent=context)


def test_snapshots_are_read_from_the_output_of_restic():
    table = ("ID        Time                 Host       Tags\n" + "-" * 50 + "\n"
             "834e4bdf  2026-12-29 01:10:12  nextcloud\n0a1b2c3d  2026-12-30 01:10:09  nextcloud\n"
             + "-" * 50 + "\n2 snapshots\n")
    assert backup_ops._SNAPSHOT.findall(table) == [
        ("834e4bdf", "2026-12-29 01:10:12"), ("0a1b2c3d", "2026-12-30 01:10:09")]


class TestContainer:
    FOLDER = REPO / "container"

    def test_every_download_is_checked(self):
        text = (self.FOLDER / "Containerfile").read_text()
        sums = (self.FOLDER / "tools.sha256").read_text()
        names = [n.replace("$arch", "amd64") for n in re.findall(r'get "([^"]+)"', text)]
        assert len(names) == 5
        for name in names:
            assert re.search(rf"^[0-9a-f]{{64}}  {re.escape(name)}$", sums, re.MULTILINE), name
        assert re.search(r"^FROM \S+@sha256:[0-9a-f]{64}$", text, re.MULTILINE) and "--require-hashes" in text

    def test_flux_matches_the_cluster(self):
        flux = re.search(r"flux_([0-9.]+)_linux", (self.FOLDER / "tools.sha256").read_text())[1]
        assert f"v{flux}" in (REPO / "clusters/production/flux-system/gotk-components.yaml").read_text()

    def test_nothing_is_published(self):
        """QU4: with the host's network, the page stays on 127.0.0.1 and no port can be opened."""
        launcher = (self.FOLDER / "noah").read_text().partition("args=(")[2]
        assert "--network=host" in launcher
        assert not re.search(r"--publish|\s-p\s|0\.0\.0\.0|--privileged", launcher)

    def test_lock_covers_what_noah_needs(self):
        lock = (self.FOLDER / "requirements.lock").read_text()
        for line in (self.FOLDER / "requirements.in").read_text().splitlines():
            if line and not line.startswith("#"):
                assert re.search(rf"^{re.escape(line.replace('.', '-'))}==", lock, re.MULTILINE), line


class TestHistory:
    @pytest.fixture(autouse=True)
    def on(self, root, monkeypatch):
        monkeypatch.setattr(history, "ENABLED", True)
        monkeypatch.delenv("NOAH_RUN", raising=False)
        self.root = root

    def test_steps_belong_to_the_command_that_ran_them(self):
        with history.recorded(self.root, "install"), history.recorded(self.root, "cluster bootstrap"):
            history.phase("NOAH bootstrap — phase 2, install primary K3s server")
            history.phase("NOAH bootstrap — phase 4, validate cluster")
        with pytest.raises(SystemExit), history.recorded(self.root, "backup restore", "nextcloud"):
            sys.exit(1)
        restore, install = history.read(self.root, busy=False)
        assert (restore["title"], restore["state"]) == ("Restore: Nextcloud", "failed")
        bootstrap, = install["steps"]
        assert [s["title"] for s in bootstrap["steps"]] == ["Install primary K3s server", "Validate cluster"]
        assert all(s["end"] >= s["start"] and s["state"] == "done" for s in bootstrap["steps"])

    def test_command_without_an_end(self):
        history._write(self.root, id="a", parent="", command="cluster bootstrap", subject="")
        assert history.read(self.root, busy=True)[0]["state"] == "running"
        assert history.read(self.root, busy=False)[0]["state"] == "interrupted"

    def test_commands_are_recorded_without_their_arguments(self):
        CliRunner().invoke(noah.cli, ["garage", "admin", "set-cloud", "--provider=ovh",
                                      "--field=client_secret=planted-secret"])
        text = (self.root / ".noah/history.jsonl").read_text()
        assert "garage admin set-cloud" in text and "planted-secret" not in text
        assert (self.root / ".noah/history.jsonl").stat().st_mode & 0o077 == 0

    def test_every_recorded_command_has_a_title(self):
        for name in history.TITLES:
            command = noah.cli
            for part in name.split():
                command = command.commands[part]
            assert command.callback.__name__ and hasattr(command.callback, "__wrapped__"), name
