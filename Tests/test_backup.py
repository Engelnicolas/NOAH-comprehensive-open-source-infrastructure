"""Backups to Garage: manifests, wiring and `noah backup` (docs/DESIGN.md, section B)."""
import importlib.util
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import click
import pytest
import yaml

from Scripts.backup import backup_ops
from Scripts.gitops import gitops_init
from Scripts.security.security_manager import BACKUP_APPS, NoahSecurityManager

ROOT = Path(__file__).resolve().parent.parent
BACKUP = ROOT / "gitops/apps-extra/backup"
SCRIPTS = sorted((BACKUP / "common").glob("*.sh"))


def cronjobs(app):
    docs = yaml.safe_load_all((BACKUP / app / "cronjobs.yaml").read_text())
    return {d["metadata"]["name"]: d["spec"] for d in docs}


def pod(app, kind):
    return cronjobs(app)[kind]["jobTemplate"]["spec"]["template"]["spec"]


def containers(app, kind):
    spec = pod(app, kind)
    return {c["name"]: c for c in spec.get("initContainers", []) + spec["containers"]}


class TestManifests:
    def test_one_directory_per_application(self):
        assert {p.name for p in BACKUP.iterdir()} == {*BACKUP_APPS, "common"}
        for app in BACKUP_APPS:
            assert yaml.safe_load((BACKUP / app / "kustomization.yaml").read_text())["namespace"] == app

    @pytest.mark.parametrize("app", BACKUP_APPS)
    def test_restore_never_runs_by_itself_nor_twice(self, app):
        spec = cronjobs(app)["restore"]
        assert spec["suspend"] is True
        assert spec["jobTemplate"]["spec"]["backoffLimit"] == 0
        assert "suspend" not in cronjobs(app)["backup"]
        assert cronjobs(app)["backup"]["concurrencyPolicy"] == "Forbid"

    @pytest.mark.parametrize("app", BACKUP_APPS)
    def test_what_is_saved_is_what_is_restored(self, app):
        saved = containers(app, "backup")["restic"]["command"][2:]
        restored = containers(app, "restore")["restic"]["command"][2:]
        assert [p.replace("/version.php", "") for p in saved] == restored

    @pytest.mark.parametrize("app", BACKUP_APPS)
    def test_the_live_volume_is_read_only_during_a_backup(self, app):
        for container in containers(app, "backup").values():
            for mount in container["volumeMounts"]:
                if mount["name"] == "live":
                    assert mount["readOnly"] is True

    @pytest.mark.parametrize("app", BACKUP_APPS)
    @pytest.mark.parametrize("kind", ("backup", "restore"))
    def test_containers_are_confined(self, app, kind):
        spec = pod(app, kind)
        assert spec["automountServiceAccountToken"] is False
        if kind == "backup":
            assert spec["securityContext"]["runAsNonRoot"] is True
        for container in containers(app, kind).values():
            security = container["securityContext"]
            assert security["allowPrivilegeEscalation"] is False
            assert security["readOnlyRootFilesystem"] is True
            assert security["capabilities"]["drop"] == ["ALL"]

    def test_stalwart_copy_is_checked_by_the_deployed_version(self):
        deployed = yaml.safe_load((ROOT / "gitops/apps-extra/stalwart/statefulset.yaml").read_text())
        check = containers("stalwart", "backup")["check"]
        assert check["image"] == deployed["spec"]["template"]["spec"]["containers"][0]["image"]
        # Without it the kernel refuses to run the binary.
        assert check["securityContext"]["capabilities"]["add"] == ["NET_BIND_SERVICE"]

    def test_scripts_hold_nothing_flux_would_substitute(self):
        generator = yaml.safe_load((BACKUP / "common/kustomization.yaml").read_text())["configMapGenerator"][0]
        assert sorted(generator["files"]) == [p.name for p in SCRIPTS]
        for script in SCRIPTS:
            assert "${" not in script.read_text(), script.name

    def test_network_policy_opens_s3_to_the_garage_nodes_only(self):
        raw = (BACKUP / "common/networkpolicy.yaml").read_text()
        rendered = yaml.safe_load(raw.replace("${GARAGE_NODE_CIDRS}", "[10.0.2.20/32, 10.0.2.21/32]"))
        assert rendered["spec"]["egress"] == [{
            "toCIDR": ["10.0.2.20/32", "10.0.2.21/32"],
            "toPorts": [{"ports": [{"port": "443", "protocol": "TCP"}]}]}]
        flux = yaml.safe_load((ROOT / "clusters/production/apps-extra.yaml").read_text())
        source = next(s for s in flux["spec"]["postBuild"]["substituteFrom"] if s["name"] == "backup-vars")
        # Clusters without Garage have no such Secret until `secrets apply`.
        assert source["optional"] is True


class TestAlert:
    NOW = datetime(2027, 1, 3, 7, tzinfo=timezone.utc)

    @staticmethod
    def _script():
        spec = importlib.util.spec_from_file_location("check_backups", BACKUP / "stalwart/check-backups.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    @pytest.mark.parametrize("success, scheduled, created, expected", [
        ("2027-01-03T01:11:00Z", "2027-01-03T01:10:00Z", "2027-01-01T00:00:00Z", None),
        ("2027-01-02T01:11:00Z", "2027-01-03T01:10:00Z", "2027-01-01T00:00:00Z", "failed"),
        (None, "2027-01-03T01:10:00Z", "2027-01-02T14:00:00Z", "failed"),
        ("2027-01-02T01:11:00Z", "2027-01-02T01:10:00Z", "2027-01-01T00:00:00Z", "did not run"),
        (None, None, "2027-01-01T00:00:00Z", "did not run"),
        (None, None, "2027-01-03T02:00:00Z", None),  # enabled this night
        ("2027-01-03T05:00:00Z", "2027-01-03T01:10:00Z", "2027-01-01T00:00:00Z", None),  # by hand
    ])
    def test_a_missing_backup_is_found(self, success, scheduled, created, expected):
        item = {"metadata": {"name": "backup", "namespace": "nextcloud", "creationTimestamp": created},
                "status": {"lastSuccessfulTime": success, "lastScheduleTime": scheduled}}
        restore = {"metadata": {"name": "restore", "namespace": "nextcloud", "creationTimestamp": created}}
        found = self._script().problems([item, restore], self.NOW)
        assert list(found) == (["nextcloud"] if expected else [])
        assert (expected or "") in found.get("nextcloud", "")

    def test_the_mail_goes_to_the_administrator(self):
        message = self._script().compose({"nextcloud": "did not run"}, "example.com")
        assert message["To"] == "akadmin@example.com"
        assert "nextcloud: did not run" in message.get_content()

    def test_the_check_runs_once_no_backup_can_still_be_running(self):
        (check,) = (d for d in yaml.safe_load_all((BACKUP / "stalwart/alert.yaml").read_text())
                    if d["kind"] == "CronJob")
        minute, hour = map(int, check["spec"]["schedule"].split()[:2])
        for app in BACKUP_APPS:
            spec = cronjobs(app)["backup"]
            m, h = map(int, spec["schedule"].split()[:2])
            end = h * 3600 + m * 60 + spec["jobTemplate"]["spec"]["activeDeadlineSeconds"]
            assert end < hour * 3600 + minute * 60


class TestSecrets:
    def test_one_password_per_application_and_no_rotation(self, tmp_path):
        (tmp_path / "Age").mkdir()
        manager = NoahSecurityManager(project_root=tmp_path)
        generators = manager._service_generators("backup")
        assert set(generators) == {f"{app}_password" for app in BACKUP_APPS}
        assert len({g() for g in generators.values()}) == len(BACKUP_APPS)
        with patch("Scripts.security.canonical_store.get_canonical_store") as store:
            assert manager.rotate_service_secrets_canonical("backup") == {}
        store.assert_not_called()

    def test_templates_are_valid_yaml_once_filled(self):
        pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
        store = MagicMock()
        store.get_service_secrets.side_effect = lambda service: {
            "cloudflare": {"api_token": "t"}, "backup": {f"{a}_password": f"pw-{a}" for a in BACKUP_APPS},
        }.get(service, {})
        store.get_cluster_domain.return_value = None
        store.get_garage_endpoint.return_value = {"nodes": ["10.0.2.20", "10.0.2.21"], "ca_pem": pem + pem}
        with patch("Scripts.security.canonical_store.get_canonical_store", return_value=store), \
             patch("Scripts.security.security_manager.NoahSecurityManager"):
            out = gitops_init.render_app_secret_manifests(ROOT, "example.org")
        secrets = {(d["metadata"]["namespace"], d["metadata"]["name"]): d["stringData"]
                   for d in yaml.safe_load_all(out)}
        for app in BACKUP_APPS:
            data = secrets[app, "backup-repository"]
            assert data["S3_NODES"] == "10.0.2.20 10.0.2.21"
            assert data["RESTIC_PASSWORD"] == f"pw-{app}"
            assert data["ca.crt"].strip() == (pem + pem).strip()
        assert yaml.safe_load(secrets["flux-system", "backup-vars"]["GARAGE_NODE_CIDRS"]) == [
            "10.0.2.20/32", "10.0.2.21/32"]


class TestToggle:
    def listed(self, tmp_path):
        return yaml.safe_load((tmp_path / "apps-extra/kustomization.yaml").read_text())["resources"]

    @pytest.fixture
    def tree(self, tmp_path):
        (tmp_path / "apps-extra").mkdir()
        (tmp_path / "apps-extra/kustomization.yaml").write_text("resources:\n  - nextcloud\n  - stalwart\n")
        return tmp_path

    def test_backups_follow_their_application(self, tree):
        def silent(*a): pass
        gitops_init._set_backups(tree, True, silent)
        assert self.listed(tree)[2:] == [f"backup/{app}" for app in BACKUP_APPS]
        gitops_init._set_backups(tree, False, silent)
        assert self.listed(tree) == ["nextcloud", "stalwart"]
        for app in ("nextcloud", "stalwart"):
            gitops_init._set_app_enabled(tree, app, False, silent, ("apps-extra",))
        gitops_init._set_backups(tree, True, silent)
        assert self.listed(tree) == ["backup/authentik"]

    def setup(self, root, endpoint, **options):
        for name in ("apps-extra", "network-policies"):
            (root / "gitops" / name).mkdir(parents=True)
            (root / "gitops" / name / "kustomization.yaml").write_text("resources:\n  - nextcloud\n  - stalwart\n")
        store = MagicMock()
        store.get_garage_endpoint.return_value = endpoint
        store.is_cluster_deployed.return_value = False
        with patch("Scripts.security.canonical_store.get_canonical_store", return_value=store), \
             patch.object(gitops_init, "_get_or_generate_secrets", return_value={}), \
             patch.object(gitops_init, "_age_public_key", return_value="age1"):
            gitops_init.setup_gitops("example.org", root, lambda *a: None, **options)
        return [e for e in self.listed(root / "gitops") if e.startswith("backup/")]

    @pytest.mark.parametrize("endpoint, options, count", (
        ({"nodes": ["10.0.2.20"]}, {}, 3),
        ({"nodes": ["10.0.2.20"]}, {"with_backups": False}, 0),
        ({}, {}, 0),
    ))
    def test_on_by_default_once_garage_is_known(self, tmp_path, endpoint, options, count):
        assert len(self.setup(tmp_path, endpoint, **options)) == count

    def test_refused_without_garage(self, tmp_path):
        with pytest.raises(RuntimeError, match="Backups need Garage"):
            self.setup(tmp_path, {}, with_backups=True)

    @pytest.mark.parametrize("app", BACKUP_APPS)
    def test_once_a_day(self, app):
        assert re.fullmatch(r"\d+ \d+ \* \* \*", cronjobs(app)["backup"]["schedule"])


class FakeCluster:
    """Records kubectl calls; `outcome` is the condition of every Job."""

    def __init__(self, outcome="Complete", active=()):
        self.outcome, self.active, self.calls, self.created = outcome, active, [], []
        self.replicas = {}

    def run(self, command, input=None, **_):
        args = command[1:]
        line = " ".join(args)
        self.calls.append(line)
        out = {}
        if "--dry-run=client" in args:
            out = {"spec": {"template": {"spec": pod(args[1], args[5].split("/")[1])}}}
        elif "create -f -" in line:
            self.created.append(json.loads(input))
        elif "get jobs" in line:
            out = {"items": [{"metadata": {"name": n}, "status": {"active": 1}} for n in self.active]}
        elif "get job " in line:
            out = {"status": {"conditions": [{"type": self.outcome, "status": "True"}]}}
        elif " scale " in line:
            self.replicas[args[3]] = int(args[4].split("=")[1])
        elif "get deployment/" in line or "get statefulset/" in line:
            n = self.replicas.get(args[3], 1)
            out = {"metadata": {}, "spec": {"replicas": n}, "status": {"replicas": n}}
        return SimpleNamespace(returncode=0, stdout=json.dumps(out), stderr="")

    def index(self, text):
        return next(i for i, c in enumerate(self.calls) if text in c)


@pytest.fixture
def cluster(monkeypatch):
    def install(**kwargs):
        fake = FakeCluster(**kwargs)
        monkeypatch.setattr(backup_ops.subprocess, "run", fake.run)
        monkeypatch.setattr(backup_ops, "_require_kubeconfig", lambda: None)
        return fake
    return install


class TestCommands:
    @pytest.mark.parametrize("app", BACKUP_APPS)
    def test_restore_stops_then_restores_then_restarts(self, cluster, app):
        fake = cluster()
        backup_ops.restore(app, "834e4bdf")
        order = [fake.index(t) for t in ('"suspend": true', "--replicas=0", "create -f -",
                                         "--replicas=1", '"suspend": false')]
        assert order == sorted(order)
        assert fake.replicas == dict.fromkeys(backup_ops.WORKLOADS[app], 1)
        assert '"value": "834e4bdf"' in json.dumps(fake.created[0])
        assert any("redis-cli" in c for c in fake.calls) == (app == "nextcloud")

    def test_flux_does_not_revert_its_own_suspension(self, cluster):
        fake = cluster()
        backup_ops.restore("authentik")
        patches = [c for c in fake.calls if "kustomization.kustomize" in c]
        assert len(patches) == 4 and all("--field-manager=flux" in c for c in patches)

    def test_a_failed_restore_leaves_the_application_stopped(self, cluster, capsys):
        fake = cluster(outcome="Failed")
        with pytest.raises(click.ClickException, match="Restore failed"):
            backup_ops.restore("nextcloud")
        assert fake.replicas == {"deployment/nextcloud": 0}
        assert not any('"suspend": false' in c or '"suspend":false' in c for c in fake.calls)
        assert "NOT restored" in capsys.readouterr().err

    def test_nothing_is_stopped_while_a_backup_runs(self, cluster):
        fake = cluster(active=("backup-29000",))
        with pytest.raises(click.ClickException, match="is running"):
            backup_ops.restore("stalwart")
        with pytest.raises(click.ClickException, match="already running"):
            backup_ops.run_backup("stalwart")
        assert not fake.replicas and not fake.created

    @pytest.mark.parametrize("snapshot", ("x; rm", "latest:/", "--help", "834e"))
    def test_snapshot_id_is_checked(self, snapshot):
        with pytest.raises(click.ClickException, match="not a snapshot"):
            backup_ops.restore("authentik", snapshot)

    def test_a_failed_backup_is_an_error(self, cluster):
        cluster(outcome="Failed")
        with pytest.raises(click.ClickException, match="failed"):
            backup_ops.run_backup("authentik")

    def test_nextcloud_jobs_and_application_share_one_database(self):
        """DESIGN.md D21: a name left behind backs up, or restores, the wrong one."""
        folder = ROOT / "gitops/apps-extra/nextcloud"
        database = [d for d in yaml.safe_load_all((folder / "database.yaml").read_text()) if d]
        cache = [d for d in yaml.safe_load_all((folder / "redis.yaml").read_text()) if d]
        values = yaml.safe_load((folder / "helmrelease.yaml").read_text())["spec"]["values"]
        (host,) = [d["metadata"]["name"] for d in database if d["kind"] == "Service"]
        (redis,) = [d["metadata"]["name"] for d in cache if d["kind"] == "Service"]
        assert values["externalDatabase"]["host"] == host and values["externalRedis"]["host"] == redis
        assert f"'dbhost' => '{host}'" in values["nextcloud"]["configs"]["database.config.php"]
        jobs = (ROOT / "gitops/apps-extra/backup/nextcloud/cronjobs.yaml").read_text()
        assert jobs.count(f"value: {host}\n") == 2
        assert f"deployment/{redis}" in Path(backup_ops.__file__).read_text()

    def test_nextcloud_uses_no_archived_image(self):
        """Bitnami's archive gets no security fix; the subcharts use nothing else."""
        folder = ROOT / "gitops/apps-extra/nextcloud"
        values = yaml.safe_load((folder / "helmrelease.yaml").read_text())["spec"]["values"]
        assert not {"postgresql", "redis", "mariadb"} & set(values)
        listed = yaml.safe_load((folder / "kustomization.yaml").read_text())["resources"]
        assert {"database.yaml", "redis.yaml"} <= set(listed)
        for name in ("database.yaml", "redis.yaml"):
            text = (folder / name).read_text()
            assert "image: bitnami" not in text and "${" not in text

    def test_every_workload_exists_in_the_manifests(self):
        assert set(backup_ops.WORKLOADS) == set(BACKUP_APPS)
        assert re.search(r"name: stalwart\b", (ROOT / "gitops/apps-extra/stalwart/statefulset.yaml").read_text())
