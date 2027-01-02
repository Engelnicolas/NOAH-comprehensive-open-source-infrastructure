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
Tests for the `setup gitops` command and the underlying setup_gitops() function.

Fast unit tests: all external I/O (SOPS binary, canonical store, secret
generation) is mocked. The integration test (requires the real sops binary) is
marked with @pytest.mark.integration.
"""

import json
import os
import sys
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).parent.parent))

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

DOMAIN = "test.example.org"
NODE_IP = "203.0.113.7"
AGE_PUBLIC_KEY = "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq5zuzd"

FAKE_SECRETS = {
    "REPLACE_WITH_CLOUDFLARE_TOKEN":       "cf-token-abc",
    "REPLACE_WITH_50_CHAR_SECRET":         "a" * 50,
    "REPLACE_WITH_ADMIN_PASSWORD":         "admin-pass",
    "REPLACE_WITH_BOOTSTRAP_TOKEN":        "bootstrap-tok",
    "REPLACE_WITH_POSTGRES_PASSWORD":      "pg-pass",
    "REPLACE_WITH_POSTGRES_ROOT_PASSWORD": "pg-pass",
    "REPLACE_WITH_OIDC_CLIENT_ID":         "headlamp",
    "REPLACE_WITH_OIDC_CLIENT_SECRET":     "oidc-secret",
    "REPLACE_WITH_NEXTCLOUD_ADMIN_PASSWORD":     "nc-admin-pass",
    "REPLACE_WITH_NEXTCLOUD_DB_PASSWORD":        "nc-db-pass",
    "REPLACE_WITH_NEXTCLOUD_DB_ROOT_PASSWORD":   "nc-db-root-pass",
    "REPLACE_WITH_NEXTCLOUD_REDIS_PASSWORD":     "nc-redis-pass",
    "REPLACE_WITH_NEXTCLOUD_OIDC_CLIENT_ID":     "nextcloud",
    "REPLACE_WITH_NEXTCLOUD_OIDC_CLIENT_SECRET": "nc-oidc-secret",
    "REPLACE_WITH_STALWART_ADMIN_PASSWORD":      "st-admin-pass",
    "REPLACE_WITH_STALWART_OIDC_CLIENT_ID":      "stalwart",
    "REPLACE_WITH_STALWART_OIDC_CLIENT_SECRET":  "st-oidc-secret",
    "REPLACE_WITH_STALWART_DKIM_KEY_PEM":  "fake-dkim-pem",
    "REPLACE_WITH_STALWART_DKIM_TXT":      "v=DKIM1; k=rsa; p=fake",
    "REPLACE_WITH_JITSI_JWT_APP_SECRET":       "jitsi-jwt",
    "REPLACE_WITH_JITSI_JICOFO_AUTH_PASSWORD": "jitsi-jicofo",
    "REPLACE_WITH_JITSI_JVB_AUTH_PASSWORD":    "jitsi-jvb",
    "REPLACE_WITH_JITSI_TURN_SECRET":          "jitsi-turn",
    "REPLACE_WITH_CROWDSEC_BOUNCER_KEY":       "crowdsec-bouncer-key",
    # Garage S3 consumption keys (Garage.md §7). garage-gitmirror has no
    # placeholder on purpose: it has no consuming namespace and no manifest.
    "REPLACE_WITH_GARAGE_NEXTCLOUD_KEY_ID": "GK" + "0" * 24,
    "REPLACE_WITH_GARAGE_NEXTCLOUD_SECRET": "1" * 64,
    "REPLACE_WITH_GARAGE_PGWAL_KEY_ID":     "GK" + "2" * 24,
    "REPLACE_WITH_GARAGE_PGWAL_SECRET":     "3" * 64,
    "REPLACE_WITH_GARAGE_LOGS_KEY_ID":      "GK" + "6" * 24,
    "REPLACE_WITH_GARAGE_LOGS_SECRET":      "7" * 64,
    "REPLACE_WITH_GARAGE_BACKUP_KEY_ID":    "GK" + "8" * 24,
    "REPLACE_WITH_GARAGE_BACKUP_SECRET":    "9" * 64,
    "REPLACE_WITH_GARAGE_NODES":            "'10.0.2.20 10.0.2.21'",
    "REPLACE_WITH_GARAGE_NODE_CIDRS":       "[10.0.2.20/32, 10.0.2.21/32]",
    "REPLACE_WITH_GARAGE_CA_PEM":           "fake-ca-pem",
    "REPLACE_WITH_BACKUP_AUTHENTIK_PASSWORD": "restic-authentik",
    "REPLACE_WITH_BACKUP_NEXTCLOUD_PASSWORD": "restic-nextcloud",
    "REPLACE_WITH_BACKUP_STALWART_PASSWORD":  "restic-stalwart",
    "admin@example.com":                   f"admin@{DOMAIN}",
    "example.com":                         DOMAIN,
}


@pytest.fixture()
def project_root(tmp_path):
    """Minimal project root containing Age/keys.txt (fake age key)."""
    age_dir = tmp_path / "Age"
    age_dir.mkdir()
    (age_dir / "keys.txt").write_text(
        f"# created: 2026-01-01T00:00:00Z\n"
        f"# public key: {AGE_PUBLIC_KEY}\n"
        f"AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\n"
    )
    return tmp_path


def _noop_print_status(msg, level="INFO"):
    pass


# ---------------------------------------------------------------------------
# Unit tests — setup_gitops() internals
# ---------------------------------------------------------------------------

class TestAgePublicKey:
    def test_reads_comment_format(self, project_root):
        from Scripts.gitops.gitops_init import _age_public_key
        assert _age_public_key(project_root) == AGE_PUBLIC_KEY

    def test_reads_bare_age1_line(self, tmp_path):
        from Scripts.gitops.gitops_init import _age_public_key
        (tmp_path / "Age").mkdir()
        (tmp_path / "Age" / "keys.txt").write_text(
            f"{AGE_PUBLIC_KEY}\nAGE-SECRET-KEY-1...\n"
        )
        assert _age_public_key(tmp_path) == AGE_PUBLIC_KEY

    def test_raises_when_missing(self, tmp_path):
        from Scripts.gitops.gitops_init import _age_public_key
        with pytest.raises(RuntimeError, match="Age key not found"):
            _age_public_key(tmp_path)


class TestWriteSopsYaml:
    def test_creates_file_with_correct_key(self, tmp_path):
        from Scripts.gitops.gitops_init import _write_sops_yaml
        _write_sops_yaml(tmp_path, AGE_PUBLIC_KEY)
        content = (tmp_path / ".sops.yaml").read_text()
        assert AGE_PUBLIC_KEY in content
        assert "enc" in content  # path_regex contains \.enc\.yaml$ (regex-escaped)


class TestFillFile:
    def test_replaces_all_placeholders(self, tmp_path):
        from Scripts.gitops.gitops_init import _fill_file
        f = tmp_path / "secret.enc.yaml"
        f.write_text("token: REPLACE_WITH_CLOUDFLARE_TOKEN\nemail: admin@example.com\n")
        _fill_file(f, {"REPLACE_WITH_CLOUDFLARE_TOKEN": "tok123", "admin@example.com": "admin@real.com"})
        content = f.read_text()
        assert "tok123" in content
        assert "admin@real.com" in content
        assert "REPLACE_WITH" not in content


class TestGetOrGenerateSecrets:
    def test_returns_all_keys_and_raises_without_cf_token(self, project_root):
        from Scripts.gitops.gitops_init import _get_or_generate_secrets

        mock_store = MagicMock()
        mock_store.get_service_secrets.side_effect = lambda svc: {
            "cloudflare": {"api_token": None},
            "authentik":  {"secret_key": "sk", "bootstrap_password": "bp",
                           "bootstrap_token": "bt", "postgresql_password": "pp"},
            "headlamp":   {"oidc_client_id": "headlamp", "oidc_client_secret": "os"},
            # Empty dkim_private_key keeps _dkim_txt_value from invoking openssl.
            "nextcloud":  {"oidc_client_id": "nextcloud"},
            "stalwart":   {"oidc_client_id": "stalwart", "dkim_private_key": ""},
            "jitsi":      {},
            "crowdsec":   {},
            "backup":     {},
        }[svc]

        with patch("Scripts.security.canonical_store.get_canonical_store", return_value=mock_store), \
             patch("Scripts.security.security_manager.NoahSecurityManager"):
            with pytest.raises(RuntimeError, match="Cloudflare API token not found"):
                _get_or_generate_secrets(project_root, DOMAIN)

    def test_returns_mapping_with_cf_token(self, project_root):
        from Scripts.gitops.gitops_init import _get_or_generate_secrets

        mock_store = MagicMock()
        mock_store.get_service_secrets.side_effect = lambda svc: {
            "cloudflare": {"api_token": "cf-tok"},
            "authentik":  {"secret_key": "sk", "bootstrap_password": "bp",
                           "bootstrap_token": "bt", "postgresql_password": "pp"},
            "headlamp":   {"oidc_client_id": "headlamp", "oidc_client_secret": "os"},
            "nextcloud":  {"oidc_client_id": "nextcloud"},
            "stalwart":   {"oidc_client_id": "stalwart", "dkim_private_key": ""},
            "jitsi":      {},
            "crowdsec":   {},
            "garage-nextcloud": {"access_key_id": "GK1", "secret_access_key": "s1"},
            "garage-pgwal":     {"access_key_id": "GK2", "secret_access_key": "s2"},
            "garage-gitmirror": {"access_key_id": "GK4", "secret_access_key": "s4"},
            "garage-logs":      {"access_key_id": "GK5", "secret_access_key": "s5"},
            "garage-backup":    {"access_key_id": "GK6", "secret_access_key": "s6"},
            "backup":           {"authentik_password": "r1"},
        }[svc]

        with patch("Scripts.security.canonical_store.get_canonical_store", return_value=mock_store), \
             patch("Scripts.security.security_manager.NoahSecurityManager"):
            result = _get_or_generate_secrets(project_root, DOMAIN)

        assert result["REPLACE_WITH_CLOUDFLARE_TOKEN"] == "cf-tok"
        assert result["REPLACE_WITH_OIDC_CLIENT_ID"] == "headlamp"
        assert result["admin@example.com"] == f"admin@{DOMAIN}"


class TestRenderAppSecretManifests:
    """Out-of-band delivery path: secrets are rendered in memory (and applied via
    kubectl by the app-secrets role) rather than committed to Git."""

    def _render(self, project_root):
        from Scripts.gitops.gitops_init import render_app_secret_manifests
        mock_store = MagicMock()
        mock_store.get_cluster_domain.return_value = None
        with patch("Scripts.gitops.gitops_init._get_or_generate_secrets",
                   return_value=dict(FAKE_SECRETS)), \
             patch("Scripts.security.canonical_store.get_canonical_store",
                   return_value=mock_store):
            return render_app_secret_manifests(project_root, DOMAIN)

    def test_renders_every_secret_document(self, project_root):
        # 6 core (cloudflare ×2, authentik ×2, headlamp ×2)
        # + 7 apps-extra (nextcloud ×3, stalwart ×3, jitsi ×1)
        # + 2 CrowdSec (the same key, in crowdsec and in traefik)
        # + 3 Garage S3 (nextcloud, pg-wal, logs — Garage.md §7).
        #   NOT four: garage-gitmirror is consumed outside the cluster and
        #   deliberately has no manifest.
        # + 4 backup (one repository per application, and the Flux variables)
        out = self._render(project_root)
        assert out.count("apiVersion: v1") == 22
        assert out.count("kind: Secret") == 22
        assert "\n---\n" in out  # multi-document stream

    def test_all_placeholders_filled(self, project_root):
        out = self._render(project_root)
        assert "REPLACE_WITH" not in out
        assert "example.com" not in out

    def test_contains_expected_secret_material_and_namespaces(self, project_root):
        out = self._render(project_root)
        assert "cf-token-abc" in out
        for ns in ("external-dns", "cert-manager", "authentik", "headlamp"):
            assert f"namespace: {ns}" in out

    def test_apps_extra_secrets_land_in_their_own_namespaces(self, project_root):
        out = self._render(project_root)
        # Nextcloud and Stalwart each own a namespace; their OIDC provisioning
        # Secrets instead live in authentik, where the provisioner Job runs.
        for ns in ("nextcloud", "stalwart", "flux-system"):
            assert f"namespace: {ns}" in out

    def test_nextcloud_secret_material_is_rendered(self, project_root):
        out = self._render(project_root)
        for value in ("nc-admin-pass", "nc-db-pass", "nc-db-root-pass",
                      "nc-redis-pass", "nc-oidc-secret"):
            assert value in out, value

    def test_stalwart_secret_material_is_rendered(self, project_root):
        out = self._render(project_root)
        for value in ("st-admin-pass", "st-oidc-secret", "fake-dkim-pem"):
            assert value in out, value

    def test_stalwart_dkim_txt_is_delivered_to_flux_system(self, project_root):
        """The DKIM public TXT rides the out-of-band channel as stalwart-dns-vars,
        because apps-extra substitutes ${DKIM_TXT_VALUE} from it at apply time."""
        out = self._render(project_root)
        assert "name: stalwart-dns-vars" in out
        assert "DKIM_TXT_VALUE:" in out
        assert "v=DKIM1; k=rsa; p=fake" in out


# ---------------------------------------------------------------------------
# Unit tests — the opt-in Stalwart toggle
# ---------------------------------------------------------------------------

class TestStalwartToggle:
    """_set_app_enabled rewrites apps-extra/ AND network-policies/
    kustomization.yaml to match the requested state, so the flag is not sticky
    across runs and the mail host policy always follows Stalwart (F10)."""

    def _gitops_dir(self, tmp_path, resources, policies=("host.yaml",)):
        for name, entries in (("apps-extra", resources), ("network-policies", policies)):
            d = tmp_path / name
            d.mkdir(parents=True)
            body = "".join(f"  - {r}\n" for r in entries)
            (d / "kustomization.yaml").write_text(
                f"---\nkind: Kustomization\nresources:\n{body}"
            )
        return tmp_path

    def _resources(self, gitops_dir, name="apps-extra"):
        return yaml.safe_load(
            (gitops_dir / name / "kustomization.yaml").read_text()
        )["resources"]

    def test_both_kustomizations_are_toggled_together(self, tmp_path):
        """TF7: the mail host policy is listed exactly when Stalwart is."""
        from Scripts.gitops import gitops_init
        d = self._gitops_dir(tmp_path, ["nextcloud"])
        gitops_init._set_app_enabled(d, "stalwart", True, _noop_print_status)
        assert "stalwart" in self._resources(d, "network-policies")
        gitops_init._set_app_enabled(d, "stalwart", False, _noop_print_status)
        assert self._resources(d, "network-policies") == ["host.yaml"]
        assert self._resources(d) == ["nextcloud"]

    def test_disabling_removes_a_previously_added_entry(self, tmp_path):
        from Scripts.gitops import gitops_init
        d = self._gitops_dir(tmp_path, ["nextcloud", "stalwart"])
        gitops_init._set_app_enabled(d, "stalwart", False, _noop_print_status)
        assert self._resources(d) == ["nextcloud"]

    def test_enabling_twice_does_not_duplicate_the_entry(self, tmp_path):
        from Scripts.gitops import gitops_init
        d = self._gitops_dir(tmp_path, ["nextcloud"])
        gitops_init._set_app_enabled(d, "stalwart", True, _noop_print_status)
        gitops_init._set_app_enabled(d, "stalwart", True, _noop_print_status)
        assert self._resources(d) == ["nextcloud", "stalwart"]

    def test_jitsi_is_toggled_without_touching_stalwart(self, tmp_path):
        from Scripts.gitops import gitops_init
        d = self._gitops_dir(tmp_path, ["nextcloud", "stalwart"])
        assert not gitops_init.app_enabled(d, "jitsi")
        gitops_init._set_app_enabled(d, "jitsi", True, _noop_print_status)
        assert gitops_init.app_enabled(d, "jitsi")
        assert self._resources(d) == ["nextcloud", "stalwart", "jitsi"]
        assert self._resources(d, "network-policies") == ["host.yaml", "jitsi"]
        gitops_init._set_app_enabled(d, "jitsi", False, _noop_print_status)
        assert self._resources(d) == ["nextcloud", "stalwart"]
        assert self._resources(d, "network-policies") == ["host.yaml"]

    def test_missing_kustomization_raises(self, tmp_path):
        from Scripts.gitops import gitops_init
        with pytest.raises(RuntimeError, match="cannot toggle the Stalwart entry"):
            gitops_init._set_app_enabled(tmp_path, "stalwart", True, _noop_print_status)


# ---------------------------------------------------------------------------
# Unit tests — setup_gitops() end-to-end (in-place; SOPS + store mocked)
# ---------------------------------------------------------------------------

class TestSetupGitopsInPlace:
    """setup_gitops() leaves both ${DOMAIN} and ${NODE_PUBLIC_IP} untouched for
    Flux to substitute at apply time from the cluster-vars ConfigMap; it only
    records the node IP in the canonical store, then SOPS-encrypts. SOPS, the
    canonical store and secret generation are mocked."""

    def _run(self, project_root, node_public_ip=None, deployed=False, **choices):
        from Scripts.gitops import gitops_init

        hr_dir = project_root / "gitops" / "infrastructure" / "traefik"
        hr_dir.mkdir(parents=True)
        hr = hr_dir / "helmrelease.yaml"
        hr.write_text(
            "host: auth.${DOMAIN}\n"
            "ip: ${NODE_PUBLIC_IP}\n"
        )

        # setup_gitops toggles the optional applications here.
        extra_dir = project_root / "gitops" / "apps-extra"
        extra_dir.mkdir(parents=True)
        (extra_dir / "kustomization.yaml").write_text(
            "---\nkind: Kustomization\nresources:\n  - anchor.yaml\n  - nextcloud\n  - stalwart\n"
        )
        # ... and here, for their policies (F10).
        policies_dir = project_root / "gitops" / "network-policies"
        policies_dir.mkdir(parents=True)
        (policies_dir / "kustomization.yaml").write_text(
            "---\nkind: Kustomization\nresources:\n  - host.yaml\n  - nextcloud\n  - stalwart\n"
        )

        store = MagicMock()
        store.get_cluster_domain.return_value = None
        store.get_node_public_ip.return_value = None
        store.get_garage_endpoint.return_value = {}
        store.is_cluster_deployed.return_value = deployed

        with patch.object(gitops_init, "_get_or_generate_secrets",
                          return_value=dict(FAKE_SECRETS)), \
             patch.object(gitops_init, "_sops_encrypt"), \
             patch("Scripts.security.canonical_store.get_canonical_store",
                   return_value=store):
            gitops_init.setup_gitops(
                domain=DOMAIN,
                project_root=project_root,
                print_status=_noop_print_status,
                node_public_ip=node_public_ip,
                **choices,
            )
        return hr, store

    def _apps_extra_resources(self, project_root):
        return yaml.safe_load(
            (project_root / "gitops" / "apps-extra" / "kustomization.yaml").read_text()
        )["resources"]

    @pytest.mark.parametrize("choices, expected", (
        ({}, ["nextcloud", "stalwart"]),                      # current choice kept
        ({"with_stalwart": False}, ["nextcloud"]),
        ({"profile": "minimal"}, []),
        ({"profile": "full"}, ["nextcloud", "stalwart", "jitsi"]),
        ({"profile": "minimal", "with_nextcloud": True}, ["nextcloud"]),
        ({"profile": "full", "with_stalwart": False}, ["nextcloud", "jitsi"]),
    ))
    def test_profile_and_options_choose_the_applications(self, project_root, choices, expected):
        self._run(project_root, **choices)
        assert self._apps_extra_resources(project_root) == ["anchor.yaml", *expected]
        policies = yaml.safe_load(
            (project_root / "gitops/network-policies/kustomization.yaml").read_text())["resources"]
        assert policies == ["host.yaml", *expected]

    @pytest.mark.parametrize("choices, named", (
        ({"profile": "minimal"}, "Nextcloud and Stalwart"),
        ({"with_nextcloud": False}, "Nextcloud"),
        ({"profile": "full", "with_stalwart": False}, "Stalwart"),
    ))
    def test_deployed_cluster_keeps_the_applications_with_data(self, project_root, choices, named):
        with pytest.raises(RuntimeError, match=f"^{named} cannot be left out"):
            self._run(project_root, deployed=True, **choices)
        # Refused before anything is written, Jitsi included.
        assert self._apps_extra_resources(project_root) == ["anchor.yaml", "nextcloud", "stalwart"]

    @pytest.mark.parametrize("choices, expected", (
        ({}, ["nextcloud", "stalwart"]),
        ({"profile": "full"}, ["nextcloud", "stalwart", "jitsi"]),
        ({"with_jitsi": False}, ["nextcloud", "stalwart"]),
    ))
    def test_deployed_cluster_accepts_the_rest(self, project_root, choices, expected):
        self._run(project_root, deployed=True, **choices)
        assert self._apps_extra_resources(project_root) == ["anchor.yaml", *expected]

    def test_leaves_domain_placeholder_for_flux(self, project_root):
        hr, _ = self._run(project_root)
        text = hr.read_text()
        # ${DOMAIN} must survive setup_gitops — Flux substitutes it at apply time.
        assert "${DOMAIN}" in text
        assert DOMAIN not in text

    def test_records_node_ip_but_leaves_placeholder_when_provided(self, project_root):
        hr, store = self._run(project_root, node_public_ip=NODE_IP)
        text = hr.read_text()
        # The ${NODE_PUBLIC_IP} placeholder is left for Flux to substitute at apply
        # time; setup_gitops only records the IP in the canonical store (which the
        # flux-bootstrap role then seeds into the cluster-vars ConfigMap).
        assert "${NODE_PUBLIC_IP}" in text
        assert NODE_IP not in text
        store.set_node_public_ip.assert_called_once_with(NODE_IP)

    def test_leaves_node_ip_placeholder_when_absent(self, project_root):
        hr, store = self._run(project_root, node_public_ip=None)
        text = hr.read_text()
        assert "${NODE_PUBLIC_IP}" in text
        store.set_node_public_ip.assert_not_called()


# ---------------------------------------------------------------------------
# CLI tests — `setup gitops` command
# ---------------------------------------------------------------------------

class TestSetupGitopsCli:
    def test_command_registered(self):
        import noah
        from click.testing import CliRunner
        runner = CliRunner()
        result = runner.invoke(noah.cli, ["setup", "gitops", "--help"])
        assert result.exit_code == 0
        assert "--domain" in result.output
        assert "--node-ip" in result.output

    def test_missing_domain_exits_nonzero(self):
        import noah
        from click.testing import CliRunner
        runner = CliRunner()
        result = runner.invoke(noah.cli, ["setup", "gitops"])
        assert result.exit_code != 0
        assert "domain" in result.output.lower() or "missing" in result.output.lower()

    def test_setup_gitops_error_exits_nonzero(self):
        import noah
        from click.testing import CliRunner
        runner = CliRunner()

        with patch("Scripts.gitops.gitops_init.setup_gitops",
                   side_effect=RuntimeError("Cloudflare API token not found")), \
             patch.object(noah, "_inventory_node_ip", return_value=None):
            result = runner.invoke(noah.cli, [
                "setup", "gitops",
                "--domain", DOMAIN,
                "--node-ip", "1.2.3.4",
            ])

        assert result.exit_code != 0
        assert "Cloudflare API token not found" in result.output


# ---------------------------------------------------------------------------
# Node IP — the AWS inventory wins over the canonical store
# ---------------------------------------------------------------------------

INVENTORY_IP = "15.236.162.82"
STALE_IP = "15.224.191.139"


def _write_inventory(root: Path, public_ip: str = INVENTORY_IP) -> None:
    path = root / "Infra" / "aws" / "infra-inventory.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({
        "provider": "aws",
        "egress": "compute-node",
        "bastion": "noah-compute",
        "garage_cidr": "10.0.2.0/24",
        "compute_node": {"name": "noah-compute", "private_ip": "10.0.1.36",
                         "public_ip": public_ip},
        "garage_nodes": [{"name": "garage-a", "private_ip": "10.0.2.163",
                          "public_ip": None}],
    }))


class TestInventoryNodeIp:
    def test_none_without_inventory(self, tmp_path):
        import noah
        assert noah._inventory_node_ip(tmp_path) is None

    def test_reads_compute_public_ip(self, tmp_path):
        import noah
        _write_inventory(tmp_path)
        assert noah._inventory_node_ip(tmp_path) == INVENTORY_IP


class TestSetupGitopsNodeIp:
    def _invoke(self, args, inventory_ip, store_ip=STALE_IP):
        import noah
        from click.testing import CliRunner
        store = MagicMock()
        store.get_node_public_ip.return_value = store_ip
        with patch("Scripts.gitops.gitops_init.setup_gitops") as setup, \
             patch("Scripts.security.canonical_store.get_canonical_store",
                   return_value=store), \
             patch.object(noah, "_inventory_node_ip", return_value=inventory_ip):
            result = CliRunner().invoke(
                noah.cli, ["setup", "gitops", "--domain", DOMAIN, *args])
        return result, setup

    def test_inventory_ip_replaces_stale_store_value(self):
        result, setup = self._invoke([], inventory_ip=INVENTORY_IP)
        assert result.exit_code == 0, result.output
        assert setup.call_args.kwargs["node_public_ip"] == INVENTORY_IP

    def test_mismatched_node_ip_is_refused(self):
        result, setup = self._invoke(["--node-ip", STALE_IP], inventory_ip=INVENTORY_IP)
        assert result.exit_code != 0
        assert INVENTORY_IP in result.output
        setup.assert_not_called()

    def test_store_value_used_without_inventory(self):
        result, setup = self._invoke([], inventory_ip=None)
        assert result.exit_code == 0, result.output
        assert setup.call_args.kwargs["node_public_ip"] == STALE_IP


class TestBootstrapNodeIp:
    def _invoke(self, store_ip, inventory_ip):
        import noah
        from click.testing import CliRunner
        store = MagicMock()
        store.get_node_public_ip.return_value = store_ip
        with patch.object(noah, "cluster_bootstrap", return_value=0) as boot, \
             patch("Scripts.security.canonical_store.get_canonical_store",
                   return_value=store), \
             patch.object(noah, "_inventory_node_ip", return_value=inventory_ip):
            result = CliRunner().invoke(noah.cli, [
                "cluster", "bootstrap", "--domain", DOMAIN,
                "--flux-repo", "https://github.com/example/noah.git", "--no-wait",
                "--operator-cidr", "203.0.113.7/32",
            ])
        return result, boot

    def test_stale_recorded_ip_is_refused(self):
        result, boot = self._invoke(store_ip=STALE_IP, inventory_ip=INVENTORY_IP)
        assert result.exit_code != 0
        assert "setup gitops" in result.output
        boot.assert_not_called()

    def test_matching_recorded_ip_proceeds(self):
        result, boot = self._invoke(store_ip=INVENTORY_IP, inventory_ip=INVENTORY_IP)
        assert result.exit_code == 0, result.output
        assert boot.call_args.kwargs["node"] == INVENTORY_IP


# ---------------------------------------------------------------------------
# Integration test — requires real sops binary
# ---------------------------------------------------------------------------

@pytest.mark.integration
def test_sops_encrypt_integration(project_root, tmp_path):
    """Calls the real sops binary to verify encryption works end-to-end."""
    from Scripts.gitops.gitops_init import _write_sops_yaml

    _write_sops_yaml(tmp_path, AGE_PUBLIC_KEY)
    enc_file = tmp_path / "test.enc.yaml"
    enc_file.write_text("stringData:\n  token: mysecret\n")

    age_key_file = project_root / "Age" / "keys.txt"
    env = {**os.environ, "SOPS_AGE_KEY_FILE": str(age_key_file)}
    result = subprocess.run(
        ["sops", "--encrypt", "--in-place", str(enc_file)],
        env=env, capture_output=True, text=True
    )
    if result.returncode != 0:
        pytest.skip(f"sops binary not available or key mismatch: {result.stderr}")

    content = enc_file.read_text()
    assert "mysecret" not in content
    assert "ENC[" in content


# ---------------------------------------------------------------------------
# Structural checks on the committed apps-extra tree (Nextcloud + Stalwart).
# These read the real repository, so they catch an app that was added to the
# manifests but never wired into the Kustomization graph.
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parent.parent
# Listed in the committed Kustomization; `setup gitops --profile` changes it (D20).
APPS_EXTRA = ('nextcloud', 'stalwart')
OPT_IN_APPS_EXTRA = ('jitsi',)
ANCHOR = 'anchor.yaml'
# Not an application: listed per application once Garage is provisioned.
BACKUPS = 'backup'


def _load_yaml(path):
    return yaml.safe_load(path.read_text())


class TestAppsExtraWiring:
    def test_kustomization_lists_exactly_the_default_apps(self):
        listed = _load_yaml(REPO_ROOT / 'gitops/apps-extra/kustomization.yaml')['resources']
        assert sorted(e for e in set(listed) - set(OPT_IN_APPS_EXTRA) if not e.startswith(f'{BACKUPS}/')) == sorted(
            (ANCHOR, *APPS_EXTRA))

    def test_every_app_directory_is_default_or_optional(self):
        """Catches an app added to the manifests but wired into neither list."""
        on_disk = sorted(
            p.name for p in (REPO_ROOT / 'gitops/apps-extra').iterdir()
            if p.is_dir() and not p.name.startswith('.')
        )
        assert on_disk == sorted((*APPS_EXTRA, *OPT_IN_APPS_EXTRA, BACKUPS))

    @pytest.mark.parametrize('app', APPS_EXTRA)
    def test_app_is_listed(self, app):
        listed = _load_yaml(REPO_ROOT / 'gitops/apps-extra/kustomization.yaml')['resources']
        assert app in listed

    @pytest.mark.parametrize('app', APPS_EXTRA + OPT_IN_APPS_EXTRA)
    def test_app_declares_its_own_namespace(self, app):
        ns = _load_yaml(REPO_ROOT / f'gitops/apps-extra/{app}/namespace.yaml')
        assert ns['kind'] == 'Namespace'
        assert ns['metadata']['name'] == app

    def test_flux_reconciles_apps_extra_after_apps(self):
        """apps-extra must not race ahead of the Authentik OIDC clients it needs."""
        k = _load_yaml(REPO_ROOT / 'clusters/production/apps-extra.yaml')
        assert k['spec']['path'] == './gitops/apps-extra'
        assert 'apps' in [d['name'] for d in k['spec']['dependsOn']]

    def test_stalwart_dns_records_consume_the_substituted_dkim_value(self):
        raw = (REPO_ROOT / 'gitops/apps-extra/stalwart/dns-records.yaml').read_text()
        assert '${DKIM_TXT_VALUE}' in raw
        substitute_from = _load_yaml(
            REPO_ROOT / 'clusters/production/apps-extra.yaml'
        )['spec']['postBuild']['substituteFrom']
        assert 'stalwart-dns-vars' in [s['name'] for s in substitute_from]


# ---------------------------------------------------------------------------
# D20: the lock on Nextcloud and Stalwart opens again only after a destroy
# ---------------------------------------------------------------------------

class TestDeployedMark:
    """The store is always a mock: the real one belongs to the operator."""

    @pytest.fixture
    def store(self):
        store = MagicMock()
        store.is_cluster_deployed.return_value = True
        store.data = {}
        return store

    @pytest.mark.parametrize("subcommand, rc, cleared", (
        ("destroy", 0, True), ("destroy", 1, False), ("apply", 0, False)))
    def test_tofu_destroy_clears_it(self, tmp_path, monkeypatch, store, subcommand, rc, cleared):
        import noah
        (tmp_path / "Infra/ovh").mkdir(parents=True)
        monkeypatch.chdir(tmp_path)
        with patch("Scripts.garage.admin_store.require_admin_identity"), \
             patch("Scripts.garage.admin_store.get_admin_store"), \
             patch("Scripts.garage.admin_store.tofu_environment",
                   return_value={"TF_VAR_state_passphrase": "x"}), \
             patch("Scripts.security.canonical_store.get_canonical_store", return_value=store), \
             patch.object(noah, "_ssh_public_keys", return_value={}), \
             patch.object(noah, "run_to_completion", return_value=rc):
            assert noah._tofu([subcommand], "ovh") == rc
        assert store.set_cluster_deployed.call_args_list == ([((False,),)] if cleared else [])

    @pytest.mark.parametrize("subcommand, rc, kept", (
        ("plan", 0, True), ("apply", 0, False), ("apply", 1, False), ("destroy", 0, False)))
    def test_tofu_forgets_the_host_keys_of_the_nodes(self, tmp_path, monkeypatch, store, subcommand, rc, kept):
        """Same private addresses, new machines: an apply that fails half-way counts."""
        import noah
        from Scripts.garage.garage_deploy import known_hosts_file
        (tmp_path / "Infra/ovh").mkdir(parents=True)
        monkeypatch.chdir(tmp_path)
        known = known_hosts_file(tmp_path)
        known.parent.mkdir()
        known.touch()
        with patch("Scripts.garage.admin_store.require_admin_identity"), \
             patch("Scripts.garage.admin_store.get_admin_store"), \
             patch("Scripts.garage.admin_store.tofu_environment",
                   return_value={"TF_VAR_state_passphrase": "x"}), \
             patch("Scripts.security.canonical_store.get_canonical_store", return_value=store), \
             patch.object(noah, "_ssh_public_keys", return_value={}), \
             patch.object(noah, "run_to_completion", return_value=rc):
            noah._tofu([subcommand], "ovh")
        assert known.exists() is kept

    def test_ssh_keeps_the_nodes_out_of_the_operators_known_hosts(self, tmp_path):
        from Scripts.garage.garage_deploy import known_hosts_file, ssh_command
        root = tmp_path / "with space"
        command = ssh_command("10.0.2.20", "ubuntu", Path("key"), known_hosts_file(root), "203.0.113.10")
        parsed = subprocess.run([*command[:-1], "-G", command[-1]], capture_output=True, text=True, check=True)
        assert f'userknownhostsfile "{root}/.noah/garage_known_hosts"' in parsed.stdout \
            or f"userknownhostsfile {root}/.noah/garage_known_hosts" in parsed.stdout
        assert "stricthostkeychecking accept-new" in parsed.stdout

    @pytest.mark.parametrize("rc, cleared", ((0, True), (2, False)))
    def test_cluster_destroy_clears_it(self, store, rc, cleared):
        from Scripts.cluster_destroy import cluster_destroy_utils as destroy
        with patch.object(destroy, "_run_destroy_playbook", return_value=rc), \
             patch.object(destroy, "get_canonical_store", return_value=store), \
             patch.object(destroy, "cleanup_kubectl_cache"):
            destroy.destroy_cluster(MagicMock(), "noah", True, True, dict)
        assert store.set_cluster_deployed.called is cleared

    def test_bootstrap_sets_it_only_on_success(self):
        source = (REPO_ROOT / "Scripts/cluster_create/bootstrap_utils.py").read_text()
        (before, _) = source.split("store.set_cluster_deployed(True)")
        assert before.rstrip().splitlines()[-2].strip() == "if rc == 0:"


# ---------------------------------------------------------------------------
# Mail authentication records (docs/DESIGN.md M1-M3), tests TM1-TM3
# ---------------------------------------------------------------------------

class TestMailRecords:
    def _records(self):
        doc = _load_yaml(REPO_ROOT / 'gitops/apps-extra/stalwart/dns-records.yaml')
        return {(e['dnsName'], e['recordType']): e['targets'] for e in doc['spec']['endpoints']}

    def _plan(self):
        return (REPO_ROOT / 'gitops/apps-extra/stalwart/apply-plan-configmap.yaml').read_text()

    def test_tm1_dmarc_reports_go_to_a_declared_address(self):
        import re
        (dmarc,) = self._records()[('_dmarc.${DOMAIN}', 'TXT')]
        local = re.search(r'rua=mailto:([^@;]+)@\$\{DOMAIN\}', dmarc).group(1)
        assert re.search(rf'"name": "{local}", "domainId": "#dom0"', self._plan()), \
            f'{local}@ is not declared in the Stalwart plan: DMARC reports would bounce'

    def test_tm1_postmaster_exists(self):
        assert '"name": "postmaster"' in self._plan()

    def test_tm2_dkim_selector_matches_the_signing_key(self):
        import re
        names = [name for name, kind in self._records() if name.endswith('._domainkey.${DOMAIN}')]
        (name,) = names
        selector = name.split('._domainkey')[0]
        assert re.search(rf'"selector": "{selector}"', self._plan())

    def test_tm3_spf_authorises_the_mx_and_nothing_else(self):
        (spf,) = self._records()[('${DOMAIN}', 'TXT')]
        assert spf.startswith('v=spf1') and ' mx' in spf and spf.endswith('-all')

    def test_m2_dmarc_policy_is_none_until_validated(self):
        (dmarc,) = self._records()[('_dmarc.${DOMAIN}', 'TXT')]
        assert 'p=none' in dmarc

    def test_tm3_spf_on_the_ehlo_name(self):
        (spf,) = self._records()[('mail.${DOMAIN}', 'TXT')]
        assert spf == 'v=spf1 a -all'

    def test_m5_mta_sts_record_and_policy_host(self):
        import yaml as _yaml
        (sts,) = self._records()[('_mta-sts.${DOMAIN}', 'TXT')]
        assert sts.startswith('v=STSv1; id=')
        ingresses = list(_yaml.safe_load_all(
            (REPO_ROOT / 'gitops/apps-extra/stalwart/ingress.yaml').read_text()))
        (mta_sts,) = [i for i in ingresses
                      if i['spec']['rules'][0]['host'] == 'mta-sts.${DOMAIN}']
        (path,) = mta_sts['spec']['rules'][0]['http']['paths']
        # Only the policy, never the admin interface, on this host.
        assert (path['path'], path['pathType']) == ('/.well-known/mta-sts.txt', 'Exact')
        assert mta_sts['spec']['tls'][0]['hosts'] == ['mta-sts.${DOMAIN}']

    def test_m5_tls_reports_go_to_a_declared_address(self):
        import re
        (tlsrpt,) = self._records()[('_smtp._tls.${DOMAIN}', 'TXT')]
        assert tlsrpt.startswith('v=TLSRPTv1;')
        local = re.search(r'rua=mailto:([^@;]+)@\$\{DOMAIN\}', tlsrpt).group(1)
        assert re.search(rf'"name": "{local}", "domainId": "#dom0"', self._plan())


def test_aws_disk_holds_the_volumes_of_the_applications():
    """local-path enforces no size: a smaller disk fills up before the applications' limits."""
    import re
    claims = sum(int(size) for path in (REPO_ROOT / "gitops").rglob("*.yaml")
                 for size in re.findall(r"^\s+(?:size|storage): (\d+)Gi$", path.read_text(), re.MULTILINE))
    aws = re.search(r'variable "compute_root_volume_size" \{.*?default\s+= (\d+)',
                    (REPO_ROOT / "Infra/aws/variables.tf").read_text(), re.DOTALL)
    assert claims >= 78  # Nextcloud 50, its database 8, Stalwart 20
    assert int(aws.group(1)) > 2 * claims
