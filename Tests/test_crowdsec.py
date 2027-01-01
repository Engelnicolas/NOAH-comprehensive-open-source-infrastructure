"""CrowdSec in front of the web applications (DESIGN.md, section W)."""
import hashlib
import io
import json
import re
import shutil
import subprocess
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from Scripts.cluster_create import verify_utils as vu

ROOT = Path(__file__).resolve().parent.parent
CROWDSEC = ROOT / "gitops/infrastructure/crowdsec"
PLUGIN_SHA256 = "41586988a6025ff4dcaf6cc429455af2e7939b1a1015116638a86facf0f0884e"
MODULE = "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin"


def docs(name):
    return [d for d in yaml.safe_load_all((CROWDSEC / name).read_text()) if d]


def patches():
    return {p["path"]: p["value"] for p in yaml.safe_load((CROWDSEC / "traefik-patch.yaml").read_text())}


def values():
    return docs("helmrelease.yaml")[0]["spec"]["values"]


class TestPlugin:
    def test_archive_is_the_reviewed_one(self):
        """W2: it runs in the only web entry point; a new one is read, then recorded here."""
        archive = (CROWDSEC / "crowdsec-plugin-1.8.5.tgz").read_bytes()
        assert hashlib.sha256(archive).hexdigest() == PLUGIN_SHA256
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            assert ".traefik.yml" in tar.getnames()
            assert f"module {MODULE}\n" in tar.extractfile("go.mod").read().decode()

    def test_it_is_never_downloaded_at_start(self):
        experimental = patches()["/spec/values/experimental"]
        assert "plugins" not in experimental
        plugin = experimental["localPlugins"]["crowdsec"]
        assert plugin["mountPath"] == f"/plugins-local/src/{MODULE}"

    def test_crowdsec_down_lets_the_traffic_through(self):
        """W4. The defaults of the plugin refuse every request (measured)."""
        conf = patches()["/spec/values/extraObjects/-"]["spec"]["plugin"]["crowdsec"]
        assert conf["updateMaxFailure"] == -1
        assert conf["streamStartupBlock"] is False
        assert conf["crowdsecMode"] == "stream"
        for key in ("Unreachable", "Failure", "UnreadableBody"):
            assert conf[f"crowdsecAppsec{key}Block"] is False
        assert conf["crowdsecAppsecTimeoutMilliseconds"] <= 500

    def test_the_cluster_and_the_operator_are_never_banned(self):
        conf = patches()["/spec/values/extraObjects/-"]["spec"]["plugin"]["crowdsec"]
        assert conf["clientTrustedIPs"] == ["10.42.0.0/16", "${OPERATOR_CIDR}"]


class TestDetection:
    def test_observation_first(self):
        assert yaml.safe_load(values()["config"]["simulation.yaml"]) == {"simulation": True}

    def test_nothing_is_sent_outside(self):
        env = {e["name"]: e.get("value") for e in values()["lapi"]["env"]}
        assert env["DISABLE_ONLINE_API"] == "true"

    def test_bans_last_one_hour(self):
        profiles = list(yaml.safe_load_all(values()["config"]["profiles.yaml"]))
        assert {d["duration"] for p in profiles for d in p["decisions"]} == {"1h"}

    def test_flux_leaves_the_registration_token_alone(self):
        assert "$${REGISTRATION_TOKEN}" in values()["config"]["config.yaml.local"]

    @pytest.mark.parametrize("path, ignored", (
        ("/index.php/core/preview", True),
        ("/index.php/apps/photos/api/v1/preview/42", True),
        ("/apps/files_trashbin/preview", True),
        ("/core/previewer", False),
        ("/x/core/preview", False),
        ("/wp-login.php", False),
    ))
    def test_missing_previews_are_ignored_by_path(self, path, ignored):
        """T4 drops query strings from the access log: the hub's list never matches."""
        rule = yaml.safe_load(values()["config"]["parsers"]["s02-enrich"]["noah-whitelist.yaml"])
        patterns = [m.replace("\\\\", "\\") for e in rule["whitelist"]["expression"]
                    for m in re.findall(r"http_path matches '([^']+)'", e)]
        assert len(patterns) == 2
        assert any(re.search(p, path) for p in patterns) is ignored


class TestWaf:
    def _config(self, name):
        configs = [yaml.safe_load(c) for c in values()["appsec"]["configs"].values()]
        return next(c for c in configs if c["name"] == name)

    def test_observation_first(self):
        assert [a["appsec_config"] for a in values()["appsec"]["acquisitions"]] == ["noah/observe"]

    def test_observing_refuses_nothing_and_is_not_silent(self):
        """Without SendAlert, no alert at all; CancelEvent keeps the ban scenarios out (measured)."""
        conf = self._config("noah/observe")
        assert "inband_rules" not in conf
        assert conf["on_match"] == [
            {"filter": "IsOutBand == true", "apply": ["CancelEvent()", "SendAlert()"]}]

    def test_blocking_applies_the_rules_that_were_observed(self):
        observed = set(self._config("noah/observe")["outofband_rules"])
        assert set(self._config("noah/block")["inband_rules"]) == \
            observed - {"crowdsecurity/appsec-generic-test"}

    def test_file_contents_are_not_inspected(self):
        conf = patches()["/spec/values/extraObjects/-"]["spec"]["plugin"]["crowdsec"]
        assert conf["crowdsecAppsecExcludedLocations"] == ["nextcloud.${DOMAIN}/remote.php/dav"]


class TestPolicies:
    def test_traefik_reaches_the_api_and_the_waf(self):
        """Dropped, the WAF would cost every request its 500 ms timeout."""
        def ports(rules):
            return {p["port"] for r in rules for t in r["toPorts"] for p in t["ports"]}
        inside, traefik = (p["spec"] for p in docs("networkpolicy.yaml"))
        assert ports(traefik["egress"]) == {"8080", "7422"}
        assert ports(r for r in inside["ingress"] if any(
            "traefik" in e.get("matchLabels", {}).values() for e in r["fromEndpoints"])) == {"8080", "7422"}

    def test_they_cannot_isolate_traefik_before_the_baseline(self):
        for policy in docs("networkpolicy.yaml"):
            assert policy["spec"]["enableDefaultDeny"] == {"ingress": False, "egress": False}

    def test_only_the_rules_servers_are_reachable_outside(self):
        text = (CROWDSEC / "networkpolicy.yaml").read_text()
        names = {n["matchName"] for p in docs("networkpolicy.yaml")
                 for rule in p["spec"].get("egress", []) for n in rule.get("toFQDNs", [])}
        assert names == {"version.crowdsec.net", "cdn-hub.crowdsec.net", "hub-data.crowdsec.net"}
        assert "toEntities" not in text


class TestToggle:
    def _build(self, tmp_path, enabled):
        from Scripts.gitops.gitops_init import _set_app_enabled
        gitops = tmp_path / "gitops"
        shutil.copytree(ROOT / "gitops/infrastructure", gitops / "infrastructure")
        _set_app_enabled(gitops, "crowdsec", enabled, lambda *a: None, ("infrastructure",))
        out = subprocess.run(["kubectl", "kustomize", str(gitops / "infrastructure")],
                             capture_output=True, text=True, check=True).stdout
        return {(d["kind"], d["metadata"]["name"]): d for d in yaml.safe_load_all(out) if d}

    def test_one_option_leaves_out_both_detection_and_waf(self):
        """On or off, the committed tree is a deployment's own choice: test the option."""
        from click.testing import CliRunner

        from noah import cli
        for flag, expected in (("--without-crowdsec", False), ("--with-crowdsec", True)):
            with patch("Scripts.gitops.gitops_init.setup_gitops") as run:
                CliRunner().invoke(cli, ["setup", "gitops", "--domain", "example.org", flag])
            assert run.call_args.kwargs["with_crowdsec"] is expected

    def test_enabled_reads_the_tree(self, tmp_path):
        from Scripts.gitops.gitops_init import _set_app_enabled, crowdsec_enabled
        assert not crowdsec_enabled(tmp_path)
        shutil.copytree(ROOT / "gitops/infrastructure", tmp_path / "infrastructure")
        for enabled in (False, True):
            _set_app_enabled(tmp_path, "crowdsec", enabled, lambda *a: None, ("infrastructure",))
            assert crowdsec_enabled(tmp_path) is enabled

    @pytest.mark.skipif(not shutil.which("kubectl"), reason="kubectl needed")
    @pytest.mark.parametrize("enabled", (False, True))
    def test_plugin_middleware_and_entry_point_move_together(self, tmp_path, enabled):
        """One without the others makes every route answer 404 (measured)."""
        built = self._build(tmp_path, enabled)
        traefik = built["HelmRelease", "traefik"]["spec"]["values"]
        middlewares = traefik["ports"]["websecure"]["http"]["middlewares"]
        assert middlewares[0] == "traefik-hsts@kubernetescrd"
        assert ("traefik-crowdsec@kubernetescrd" in middlewares) is enabled
        assert ("crowdsec" in [o["metadata"]["name"] for o in traefik["extraObjects"]]) is enabled
        assert ("experimental" in traefik) is enabled
        assert (("ConfigMap", "crowdsec-plugin-1.8.5") in built) is enabled
        assert (("HelmRelease", "crowdsec") in built) is enabled

    def test_the_secret_is_delivered_to_both_namespaces_even_when_off(self):
        from Scripts.gitops.gitops_init import _DEFAULT_TEMPLATES, _SECRET_NAMESPACES
        secrets = [d for t in _DEFAULT_TEMPLATES.values() for d in yaml.safe_load_all(t)
                   if d and d["metadata"]["name"] == "crowdsec-bouncer"]
        assert {d["metadata"]["namespace"] for d in secrets} == {"traefik", "crowdsec"}
        assert len({d["stringData"]["api-key"] for d in secrets}) == 1
        assert {"traefik", "crowdsec"} <= set(_SECRET_NAMESPACES)


class TestVerify:
    @pytest.mark.parametrize("pulled, scenarios, waf, expected", (
        (10, 54, 211, [True, True, True]),
        (600, 54, 211, [False, True, True]),
        (10, 54, 0, [True, True, False]),
        (None, 0, 0, [False, False, False]),
    ))
    def test_a_blind_crowdsec_is_reported(self, pulled, scenarios, waf, expected):
        """It fails open: the sites work, and nothing is watched."""
        last = pulled and (datetime.now(timezone.utc) - timedelta(seconds=pulled)
                           ).strftime("%Y-%m-%dT%H:%M:%S.123456789Z")

        def run(cmd, **_):
            out = [{"name": "traefik", "last_pull": last}] if "bouncers" in cmd else \
                {"scenarios": [{}] * scenarios, "appsec-rules": [{}] * waf}
            return subprocess.CompletedProcess(cmd, 0, json.dumps(out), "")

        with patch.object(vu.subprocess, "run", side_effect=run):
            assert [ok for _, ok, _ in vu.crowdsec_rows()] == expected
