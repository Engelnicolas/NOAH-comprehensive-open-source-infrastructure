# SPDX-License-Identifier: AGPL-3.0-or-later
"""The web installer: who may talk to it, and what it never gives back (DESIGN.md U)."""
import asyncio
import re
from types import SimpleNamespace

import pytest
from aiohttp.test_utils import TestClient, TestServer

from Scripts.installer import checks, dns
from Scripts.installer.steps import load_answers, plan_file, save_answers
from Scripts.installer.web import app as webapp
from Scripts.utils import history
from Tests.test_installer import answers, root  # noqa: F401  (fixture)

PORT = 8686
HOST = {"Host": f"127.0.0.1:{PORT}"}
ORIGIN = {**HOST, "Origin": f"http://127.0.0.1:{PORT}"}


@pytest.fixture(autouse=True)
def offline(root, monkeypatch):  # noqa: F811
    monkeypatch.setenv("NOAH_DISABLE_SOPS", "true")
    monkeypatch.setenv("NOAH_ENVIRONMENT", "development")
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GIT_TOKEN", raising=False)
    monkeypatch.setattr(checks, "before_spending", lambda *_: [checks.Check("dns", "Domain", checks.OK, "ready")])
    monkeypatch.setattr(dns, "cloudflare_zones", lambda token: {"example.com": "1"})
    monkeypatch.setattr(checks, "origin", lambda _: ("github.com", "me", "noah"))


def browse(root, scenario, signed_in=True):  # noqa: F811
    async def main():
        app, installer = webapp.make_app(root, PORT)
        async with TestClient(TestServer(app)) as client:
            if signed_in:
                reply = await client.get(f"/login?token={installer.login_token}", headers=HOST)
                cookie = reply.cookies[webapp.COOKIE].value
                client.auth = {"Cookie": f"{webapp.COOKIE}={cookie}"}
            await scenario(client, installer)
    asyncio.run(main())


def test_only_a_signed_in_browser_on_this_address(root):  # noqa: F811
    async def scenario(client, installer):
        token = installer.login_token
        assert (await client.get("/", headers=HOST)).status == 401
        assert (await client.get("/api/jobs/x", headers=HOST)).status == 401
        assert (await client.post("/install/run", headers=ORIGIN)).status == 401
        assert (await client.post("/api/password/authentik", headers=ORIGIN)).status == 401
        assert (await client.get(f"/login?token={token}", headers={"Host": "evil.example"})).status == 421
        assert (await client.get("/login?token=wrong", headers=HOST)).status == 403
        first = await client.get(f"/login?token={token}", headers=HOST)
        cookie = first.headers["Set-Cookie"]
        assert first.status == 200 and "HttpOnly" in cookie and "SameSite=Strict" in cookie
        assert (await client.get(f"/login?token={token}", headers=HOST)).status == 403  # once
    browse(root, scenario, signed_in=False)


def test_another_site_cannot_start_anything(root):  # noqa: F811
    async def scenario(client, installer):
        for origin in ({}, {"Origin": "http://evil.example"}, {"Origin": "null"},
                       {"Origin": "http://127.0.0.1:9999"}):
            reply = await client.post("/jobs", data={"action": "status"},
                                      headers={**HOST, **client.auth, **origin})
            assert reply.status == 403
        assert installer.jobs.list() == []
    browse(root, scenario)


def test_session_expires(root):  # noqa: F811
    async def scenario(client, installer):
        assert (await client.get("/", headers={**HOST, **client.auth})).status == 200
        for key in installer.sessions:
            installer.sessions[key] -= webapp.IDLE_SECONDS
        assert (await client.get("/", headers={**HOST, **client.auth})).status == 401
    browse(root, scenario)


def test_every_page_renders_without_outside_resource_or_inline_code(root):  # noqa: F811
    save_answers(root, answers())

    async def scenario(client, _):
        for page in ("", "settings", "settings/activity", "remove", "access", "restore/authentik", *(f"install/{key}" for key, _ in webapp.STAGES if key != "run")):
            reply = await client.get(f"/{page}", headers={**HOST, **client.auth})
            text = await reply.text()
            assert reply.status == 200, page
            if page == "install/finish":  # the second apply must restate every answer
                assert "TF_VAR_meet_enabled=true" in text and "--node-count=2" in text
            assert "default-src 'none'" in reply.headers["Content-Security-Policy"]
            assert not re.search(r'<script>|<style|style="|onclick=|src="http|<link[^>]+http', text), page
    browse(root, scenario)


def test_answers_are_validated_escaped_and_kept(root):  # noqa: F811
    async def scenario(client, _):
        headers = {**ORIGIN, **client.auth}
        reply = await client.post("/install/services", headers=headers, data={
            "domain": '"><script>x</script>', "operator_cidr": "0.0.0.0/0"})
        text = await reply.text()
        assert reply.status == 422 and "<script>x" not in text and "&lt;script&gt;x" in text
        reply = await client.post("/install/services", headers=headers, allow_redirects=False, data={
            "domain": "example.com", "operator_cidr": "192.0.2.4/32", "stalwart": "on"})
        assert reply.status == 303
        kept = load_answers(root / ".noah/answers.json")
        assert (kept.domain, kept.stalwart, kept.jitsi, kept.crowdsec) == ("example.com", True, False, False)
    browse(root, scenario)


def test_a_secret_goes_in_by_stdin_and_never_comes_back(root, monkeypatch):  # noqa: F811
    save_answers(root, answers())
    (root / "Scripts/security").mkdir()
    (root / "Scripts/security/set_cloudflare_token.py").write_text(
        "import sys; open('args','w').write(' '.join(sys.argv[1:])); open('in','w').write(sys.stdin.read())")
    monkeypatch.setattr(checks, "github_token", lambda *_: "me/noah")

    async def scenario(client, installer):
        headers = {**ORIGIN, **client.auth}
        for account in ("cloudflare", "github"):
            reply = await client.post(f"/install/accounts/{account}", headers=headers,
                                      data={"token": f"planted-{account}"})
            assert reply.status == 200 and "planted" not in await reply.text()
        assert (root / "in").read_text() == "planted-cloudflare"
        assert (root / "args").read_text() == "--stdin"
        assert installer.github_token == "planted-github"
        assert not any("planted-github" in p.read_text() for p in (root / ".noah").rglob("*") if p.is_file())

        monkeypatch.setattr(dns, "cloudflare_zones", lambda _: (_ for _ in ()).throw(ValueError("refused")))
        reply = await client.post("/install/accounts/cloudflare", headers=headers, data={"token": "planted-bad"})
        text = await reply.text()
        assert reply.status == 422 and "refused" in text and "planted" not in text
    browse(root, scenario)


def test_installation_from_review_to_the_end(root):  # noqa: F811
    """AU1, AU3: the job runs the CLI and survives the server that started it."""
    save_answers(root, answers())
    (root / "noah.py").write_text(
        "import sys, time\nfrom Scripts.utils.unattended import emit\n"
        "emit('step', id='apply', status='running')\ntime.sleep(1)\nprint(sys.argv[1:])\n"
        "emit('step', id='apply', status='done')\n")
    plan_file(root, answers()).write_text("plan")
    started = {}

    async def begin(client, installer):
        reply = await client.post("/install/run", headers={**ORIGIN, **client.auth},
                                  data={"digest": "abc"}, allow_redirects=False)
        started["url"] = reply.headers["Location"]
        busy = await client.post("/jobs", headers={**ORIGIN, **client.auth}, data={"action": "status"})
        assert busy.status == 409
    browse(root, begin)

    async def later(client, installer):
        url = "/api" + started["url"]
        for _ in range(100):
            data = await (await client.get(url, headers={**HOST, **client.auth})).json()
            if data["state"] != "running":
                break
            await asyncio.sleep(0.1)
        assert data["state"] == "done" and "--approved-plan=abc" in data["log"]
        assert next(s for s in data["steps"] if s["id"] == "apply")["status"] == "done"
        page = await client.get(started["url"], headers={**HOST, **client.auth})
        assert "/install/finish" in await page.text()
        assert (await client.get("/jobs/../../x", headers={**HOST, **client.auth})).status == 404
    browse(root, later)


def test_finish_needs_the_keys_saved_elsewhere(root):  # noqa: F811
    save_answers(root, answers())

    async def scenario(client, installer):
        reply = await client.post("/install/confirm", headers={**ORIGIN, **client.auth}, data={"copied": "on"})
        assert reply.status == 422 and not installer.escrowed()
        (root / ".noah/exported-cluster").touch()
        assert installer.to_export() == ["storage"]
        (root / ".noah/exported-storage").touch()
        await client.post("/install/confirm", headers={**ORIGIN, **client.auth}, data={"copied": "on"})
        assert installer.escrowed()
    browse(root, scenario)


@pytest.fixture
def platform(root, monkeypatch):  # noqa: F811
    save_answers(root, answers())
    (root / "Infra/ovh").mkdir(parents=True)
    (root / "Infra/ovh/infra-inventory.json").write_text('{"compute_node": {"public_ip": "198.51.100.9"}}')
    (root / "noah.py").write_text(
        "import sys\nfrom Scripts.utils.unattended import emit\nopen('calls','a').write(' '.join(sys.argv[1:])+'\\n')\n"
        "emit('snapshots', items=[{'id': '834e4bdf', 'time': '2026-12-29 01:10:12'}])\n")
    return root


async def ended(installer) -> dict:
    for _ in range(100):
        job = installer.jobs.list()[0]
        if job["state"] != "running":
            return job
        await asyncio.sleep(0.1)
    raise AssertionError("still running")


def test_removal_needs_the_domain(platform):
    async def scenario(client, installer):
        headers = {**ORIGIN, **client.auth}
        assert "example.com" in await (await client.get("/remove", headers=headers)).text()
        for typed in ("", "example.org", "EXAMPLE.COM"):
            assert (await client.post("/remove", headers=headers, data={"domain": typed})).status == 422
        assert installer.jobs.list() == []
        reply = await client.post("/remove", headers=headers, data={"domain": "example.com"})
        assert reply.status == 200 and "Delete the machines" in await reply.text()
        await ended(installer)
        assert (platform / "calls").read_text() == "uninstall --confirm-domain=example.com\n"
    browse(platform, scenario)


def test_removal_is_not_offered_without_machines(root):  # noqa: F811
    save_answers(root, answers("existing"))

    async def scenario(client, _):
        text = await (await client.get("/remove", headers={**HOST, **client.auth})).text()
        assert "<form" not in text
    browse(root, scenario)


def test_restore_needs_a_listed_backup_and_the_domain(platform):
    async def scenario(client, installer):
        headers = {**ORIGIN, **client.auth}
        good = {"snapshot": "834e4bdf", "domain": "example.com"}
        assert (await client.post("/restore/nextcloud", headers=headers, data=good)).status == 422  # not listed yet
        await client.post("/jobs", headers=headers, data={"action": "backup-nextcloud"})
        await ended(installer)
        assert "834e4bdf" in await (await client.get("/restore/nextcloud", headers=headers)).text()
        for wrong in ({**good, "domain": "x"}, {**good, "snapshot": "latest"}, {**good, "snapshot": "--yes"}):
            assert (await client.post("/restore/nextcloud", headers=headers, data=wrong)).status == 422
        assert (await client.get("/restore/redis", headers=headers)).status == 404
        reply = await client.post("/restore/nextcloud", headers=headers, data=good)
        assert reply.status == 200 and "/cancel" not in await reply.text()
        job = await ended(installer)
        assert (await client.post(f"/jobs/{job['id']}/cancel", headers=headers)).status == 409
        assert (platform / "calls").read_text().splitlines()[-1] == \
            "backup restore nextcloud --snapshot=834e4bdf --yes"
    browse(platform, scenario)


def test_dashboard_tells_which_application_does_not_answer(platform, monkeypatch):
    monkeypatch.setattr(webapp, "fresh_store", lambda _: SimpleNamespace(
        is_cluster_deployed=lambda: True, get_cluster_domain=lambda: "example.com",
        get_node_public_ip=lambda: "198.51.100.9", get_garage_endpoint=lambda: "https://10.0.2.4:3900"))
    (platform / "noah.py").write_text(
        "from Scripts.utils.unattended import emit\n"
        "emit('results', urls=[{'url': 'https://auth.example.com', 'ok': True, 'detail': ''},"
        " {'url': 'https://nextcloud.example.com', 'ok': False, 'detail': 'timed out'}])\nraise SystemExit(1)\n")

    async def scenario(client, installer):
        headers = {**ORIGIN, **client.auth}
        before = await (await client.get("/", headers=headers)).text()
        assert "Not checked from here yet" in before and "No answer" not in before
        await client.post("/jobs", headers=headers, data={"action": "verify"})
        await ended(installer)
        text = await (await client.get("/", headers=headers)).text()
        assert "Nextcloud does not answer" in text
        assert (text.count(">Answers<"), text.count(">No answer<")) == (1, 1)
        assert "Not checked" in text  # the others were not in the results
    browse(platform, scenario)


def test_sign_in_details_give_a_password_only_when_asked(platform, monkeypatch):
    # Whatever is asked of the store comes back named after the service and the key.
    asked = {service: f"planted/{service}/{key}" for service, key in webapp.PASSWORDS.items()}
    monkeypatch.setattr(webapp, "fresh_store", lambda _: SimpleNamespace(
        is_cluster_deployed=lambda: True, get_cluster_domain=lambda: "example.com",
        get_service_secrets=lambda service: SimpleNamespace(get=lambda key: f"planted/{service}/{key}")))

    async def scenario(client, _):
        headers = {**ORIGIN, **client.auth}
        text = await (await client.get("/access", headers=headers)).text()
        assert "planted" not in text
        for shown in ("https://auth.example.com", "https://nextcloud.example.com/login?direct=1",
                      "akadmin@example.com", "https://cilium.example.com"):
            assert shown in text
        given = [(await (await client.post(f"/api/password/{s}", headers=headers)).json())["password"] for s in asked]
        assert given == list(asked.values())
        for refused in ("backup", "cloudflare", "garage-backup"):
            assert (await client.post(f"/api/password/{refused}", headers=headers)).status == 404
        assert (await client.get("/api/password/authentik", headers=headers)).status == 405
        save_answers(platform, answers(nextcloud=False))
        assert "nextcloud.example.com" not in await (await client.get("/access", headers=headers)).text()
    browse(platform, scenario)


def test_activity_log_shows_each_step_with_its_time(platform, monkeypatch):
    monkeypatch.setattr(history, "ENABLED", True)
    monkeypatch.delenv("NOAH_RUN", raising=False)
    with history.recorded(platform, "install"), history.recorded(platform, "cluster bootstrap"):
        history.phase("phase 1, <b>prerequisites</b>")

    async def scenario(client, _):
        headers = {**HOST, **client.auth}
        reply = await client.get("/settings/activity", headers=headers)
        text = await reply.text()
        assert reply.status == 200 and "Install the cluster" in text and "&lt;b&gt;" in text.lower()
        assert re.search(r"<time datetime=\"\d{4}-\d\d-\d\dT[^\"]+\">\d\d:\d\d:\d\d</time>", text)
        assert "style=" not in text  # refused by the CSP
        assert "example.com" in await (await client.get("/settings", headers=headers)).text()
        for page in ("/", "/settings", "/install/target"):
            menu = await (await client.get(page, headers=headers)).text()
            for link in ("/restore/nextcloud", "/settings/activity", "/remove"):
                assert f'href="{link}"' in menu
    browse(platform, scenario)
