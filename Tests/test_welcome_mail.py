"""Welcome mail sent at the end of `cluster bootstrap`."""
import subprocess
from unittest.mock import MagicMock, patch

import pytest

from Scripts.cluster_create import welcome_mail as wm

DOMAIN = "example.test"
FULL = {"nextcloud", "stalwart", "jitsi"}


def _send(apps=FULL, rc=0, stderr=b"", log="{id} (message-ingest.ham)"):
    """Run send_welcome_mail on a fake cluster; returns (result, kubectl calls)."""
    calls = []

    def run(cmd, **kwargs):
        calls.append((cmd, kwargs.get("input")))
        if "logs" in cmd:
            sent = calls[0][1].decode()
            message_id = sent.split("Message-ID: <")[1].split(">")[0]
            return subprocess.CompletedProcess(cmd, 0, log.replace("{id}", message_id), "")
        return subprocess.CompletedProcess(cmd, rc, b"", stderr)

    with patch.object(wm.subprocess, "run", side_effect=run), \
         patch("Scripts.gitops.gitops_init.app_enabled", side_effect=lambda _, app: app in apps):
        return wm.send_welcome_mail(DOMAIN, timeout=0), calls


def test_names_every_service_and_no_password():
    text = wm.compose(DOMAIN, FULL).get_content()
    for host in ("auth", "headlamp", "cilium", "nextcloud", "mail", "meet"):
        assert f"https://{host}.{DOMAIN}" in text
    assert "akadmin" in text
    assert "password show-password" in text


def test_the_canonical_store_is_never_read():
    """No password can leak into a mailbox if none is ever loaded."""
    with patch("Scripts.security.canonical_store.get_canonical_store",
               side_effect=AssertionError("store read")):
        assert _send()[0] is True


def test_only_deployed_applications_are_listed():
    text = wm.compose(DOMAIN, {"stalwart"}).get_content()
    assert "nextcloud." not in text and "meet." not in text


@pytest.mark.parametrize("kwargs, expected", (
    ({}, True),
    ({"log": "{id} (message-ingest.spam)"}, False),
    ({"log": "another-id (message-ingest.ham)"}, False),
    ({"rc": 1, "stderr": b"ConnectionRefusedError"}, False),
))
def test_success_means_seen_in_the_inbox(kwargs, expected):
    assert _send(**kwargs)[0] is expected


def test_nothing_is_sent_without_stalwart():
    assert _send(apps={"nextcloud"}) == (False, [])


@pytest.mark.parametrize("verified", (True, False))
def test_bootstrap_sends_it_only_once_the_deployment_is_verified(verified):
    from click.testing import CliRunner

    import noah
    with patch.object(noah, "cluster_bootstrap", return_value=0), \
         patch.object(noah, "_inventory_node_ip", return_value=None), \
         patch("Scripts.security.canonical_store.get_canonical_store", return_value=MagicMock()), \
         patch("Scripts.cluster_create.verify_utils.verify_deployment", return_value=verified), \
         patch("Scripts.cluster_create.welcome_mail.send_welcome_mail", return_value=False) as send:
        result = CliRunner().invoke(noah.cli, [
            "cluster", "bootstrap", "--node", "198.51.100.1", "--domain", DOMAIN,
            "--operator-cidr", "198.51.100.2/32", "--flux-repo", "https://example.test/r"])
    assert send.called is verified, result.output
    assert result.exit_code == (0 if verified else 1)   # a mail failure is not fatal
