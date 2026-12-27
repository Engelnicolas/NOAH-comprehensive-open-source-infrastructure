"""Jitsi Meet: token issuer and manifests (DESIGN.md, section J)."""
import base64
import hashlib
import hmac
import http.client
import importlib.util
import json
import re
import threading
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml

JITSI = Path(__file__).resolve().parent.parent / "gitops/apps-extra/jitsi"
SECRET = "test-secret"

spec = importlib.util.spec_from_file_location("jitsi_auth", JITSI / "jitsi_auth.py")
jitsi_auth = importlib.util.module_from_spec(spec)
spec.loader.exec_module(jitsi_auth)


def docs(name):
    return [d for d in yaml.safe_load_all((JITSI / name).read_text()) if d]


def deployments():
    return {d["metadata"]["name"]: d["spec"]["template"]["spec"]
            for name in ("prosody", "jicofo", "jvb", "web", "auth")
            for d in docs(f"{name}.yaml") if d["kind"] == "Deployment"}


def env(pod):
    return {e["name"]: e.get("value") for e in pod["containers"][0]["env"]}


@pytest.fixture
def login(monkeypatch):
    monkeypatch.setenv("JWT_APP_SECRET", SECRET)
    monkeypatch.setenv("PUBLIC_HOST", "meet.example.com")
    server = jitsi_auth.ThreadingHTTPServer(("127.0.0.1", 0), jitsi_auth.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def get(room, **identity):
        client = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        client.request("GET", f"/auth/login?room={room}",
                       headers={f"X-authentik-{k}": v.encode() for k, v in identity.items()})
        reply = client.getresponse()
        return reply.status, reply.getheader("Location")

    yield get
    server.shutdown()
    server.server_close()


def claims_of(location):
    token = parse_qs(urlsplit(location).query)["jwt"][0]
    signed, _, signature = token.rpartition(".")
    expected = hmac.new(SECRET.encode(), signed.encode(), hashlib.sha256).digest()
    assert base64.urlsafe_b64decode(signature + "=") == expected
    body = signed.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


class TestTokenIssuer:
    def test_token_is_bound_to_one_room_for_one_hour(self, login):
        status, location = login("Point%20Projet", username="alice", name="Alice Été", uid="u1")
        assert status == 302
        assert location.startswith("https://meet.example.com/Point%20Projet?jwt=")
        claims = claims_of(location)
        assert (claims["iss"], claims["aud"], claims["room"]) == ("noah", "jitsi", "point%20projet")
        assert claims["exp"] - claims["iat"] == 3600
        assert claims["context"]["user"] == {"id": "u1", "name": "Alice Été"}

    def test_no_identity_no_token(self, login):
        assert login("room") == (403, None)

    @pytest.mark.parametrize("room", ["", "*", "%2A", "a%2Fb", "%5Btenant%5Droom", "a%0d%0ab",
                                      "%2f%2fevil.example", "x" * 201])
    def test_dangerous_room_names_are_refused(self, login, room):
        assert login(room, username="alice") == (400, None)

    def test_room_claim_matches_the_name_jitsi_builds(self):
        assert jitsi_auth.room_claim("Été") == "%c3%a9t%c3%a9"


class TestManifests:
    def test_guests_are_let_in_but_the_main_domain_wants_a_token(self):
        prosody = env(deployments()["prosody"])
        assert (prosody["AUTH_TYPE"], prosody["ENABLE_AUTH"]) == ("jwt", "1")
        assert (prosody["ENABLE_GUESTS"], prosody["JWT_ALLOW_EMPTY"]) == ("1", "0")
        assert env(deployments()["jicofo"])["ENABLE_AUTH"] == "1", "else a guest opens rooms"

    def test_one_tag_for_the_four_images(self):
        images = {c["image"] for pod in deployments().values()
                  for c in pod["containers"] + pod.get("initContainers", [])
                  if c["image"].startswith("ghcr.io/jitsi/")}
        assert len(images) == 4
        assert len({i.rpartition(":")[2] for i in images}) == 1

    def test_no_service_variables_injected(self):
        """Kubernetes would set PROSODY_PORT and the like, read as settings."""
        for name, pod in deployments().items():
            assert pod["enableServiceLinks"] is False, name
            assert pod["automountServiceAccountToken"] is False, name

    def test_no_third_party_at_run_time(self):
        assert env(deployments()["jvb"])["JVB_DISABLE_STUN"] == "1"
        web = env(deployments()["web"])
        assert (web["ENABLE_P2P"], web["ENABLE_THIRD_PARTY_REQUESTS"]) == ("0", "0")
        for policy in docs("networkpolicy.yaml"):
            for rule in policy["spec"].get("egress", []):
                assert "toEntities" not in rule, policy["metadata"]["name"]

    def test_prosody_health_is_asked_from_inside(self):
        """Prosody answers /health with 403 to anything but localhost."""
        container = deployments()["prosody"]["containers"][0]
        for probe in ("startupProbe", "readinessProbe", "livenessProbe"):
            assert "exec" in container[probe], probe

    def test_jicofo_serves_the_health_page_its_probes_ask_for(self):
        assert env(deployments()["jicofo"])["JICOFO_ENABLE_HEALTH_CHECKS"] == "1"

    def test_the_relay_reaches_the_bridge_and_nothing_else(self):
        """A participant chooses the destination: anything wider than this pod is
        a way in to the cluster, whatever the network policies do (J7)."""
        relay = next(c for c in deployments()["jvb"]["containers"] if c["name"] == "turn")
        (script,) = relay["args"]
        assert re.findall(r"--allowed-peer-ip=(\S+)", script) == ['"$POD_IP"']
        assert "--denied-peer-ip=0.0.0.0-255.255.255.255" in script
        for option in ("--no-tcp-relay", "--no-udp ", "--no-tcp ", "--use-auth-secret"):
            assert option in script
        assert "--allow-loopback-peers" not in script
        assert [(p["hostPort"], p["protocol"]) for p in relay["ports"]] == [(5349, "TCP")]

    def test_participants_are_told_about_the_relay(self):
        prosody = env(deployments()["prosody"])
        assert (prosody["TURNS_HOST"], prosody["TURNS_PORT"]) == ("meet.${DOMAIN}", "5349")

    def test_nothing_is_persisted(self):
        kinds = {d["kind"] for f in JITSI.glob("*.yaml") for d in docs(f.name)}
        assert not kinds & {"PersistentVolumeClaim", "StatefulSet", "Secret"}

    def test_only_the_ingress_reaches_the_token_issuer(self):
        policy = next(d for d in docs("networkpolicy.yaml") if d["metadata"]["name"] == "jitsi-auth")
        (rule,) = policy["spec"]["ingress"]
        assert rule["fromEndpoints"] == [
            {"matchLabels": {"k8s:io.kubernetes.pod.namespace": "traefik"}}]

    def test_only_sign_in_is_behind_authentik(self):
        gated = {i["spec"]["rules"][0]["http"]["paths"][0]["path"]:
                 i["metadata"].get("annotations", {}).get(
                     "traefik.ingress.kubernetes.io/router.middlewares") == "jitsi-authentik@kubernetescrd"
                 for i in docs("ingress.yaml") if i["kind"] == "Ingress"}
        assert gated == {"/": False, "/auth/login": True, "/outpost.goauthentik.io": False}

    def test_the_url_carrying_the_token_is_not_logged(self):
        main = next(i for i in docs("ingress.yaml") if i["metadata"]["name"] == "jitsi")
        assert main["metadata"]["annotations"][
            "traefik.ingress.kubernetes.io/router.observability.accesslogs"] == "false"
