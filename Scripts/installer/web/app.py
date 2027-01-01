# SPDX-License-Identifier: AGPL-3.0-or-later
"""`noah.py web`: the installer in a browser, on this machine only.

The server holds no state of its own: it reads the stores, the inventory and the
job folders, and starts NOAH commands. Whoever controls it controls the platform,
hence the guards in `_guard` (DESIGN.md U).
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
import webbrowser
from dataclasses import fields, replace
from datetime import datetime
from pathlib import Path

import click
import requests
from aiohttp import web
from jinja2 import Environment, FileSystemLoader, StrictUndefined

from Scripts.installer import checks, dns
from Scripts.installer.escrow import DOMAINS
from Scripts.installer.jobs import Busy, Jobs
from Scripts.installer.publish import waiting_commits
from Scripts.installer.runner import plan_digest, read_plan, recorded_domain
from Scripts.installer.steps import (
    SERVICES,
    Answers,
    Journal,
    answers_file,
    cluster_deployed,
    deployed_target,
    fresh_store,
    inventory_file,
    load_answers,
    plan_file,
    save_answers,
    steps_for,
    uninstall_steps,
    write_private,
)
from Scripts.utils import history
from Scripts.utils.unattended import lock_holder, state_dir

HERE = Path(__file__).parent
IDLE_SECONDS = 30 * 60
HISTORY_SHOWN = 50
COOKIE = "noah_session"
HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; "
        "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
}
STAGES = (("workstation", "This machine"), ("target", "Where"), ("accounts", "Accounts"),
          ("services", "Applications"), ("review", "Review"), ("run", "Installation"),
          ("finish", "Finish"))
#: What the dashboard may start. Nothing here changes the platform.
ACTIONS = {
    "verify": ("Check the applications", ["cluster", "verify", "--timeout=60", "--url-timeout=60"]),
    "status": ("Show the cluster status", ["cluster", "status"]),
    "doctor": ("Check this machine", ["setup", "doctor"]),
    "backup-authentik": ("List the Authentik backups", ["backup", "list", "authentik"]),
    "backup-nextcloud": ("List the Nextcloud backups", ["backup", "list", "nextcloud"]),
    "backup-stalwart": ("List the Stalwart backups", ["backup", "list", "stalwart"]),
}
#: What /api/password gives: the key of each administrator password in the store.
PASSWORDS = {"authentik": "bootstrap_password", "nextcloud": "admin_password", "stalwart": "admin_password"}
INSTALL, PREPARE, REMOVE = "Installation", "Preparation", "Removal"
RESTORE = {app: f"Restore of {app.capitalize()}" for app in ("authentik", "nextcloud", "stalwart")}


def applications(answers: Answers) -> list[tuple[str, str, str, str]]:
    """What has a page of its own: key, name, host, purpose."""
    return [row for row in (
        ("authentik", "Authentik", "auth", "Accounts and single sign-on"),
        ("nextcloud", "Nextcloud", "nextcloud", "Files, calendars, contacts"),
        ("stalwart", "Mail", "mail", "Mailboxes of the domain"),
        ("jitsi", "Jitsi Meet", "meet", "Video meetings"),
        ("headlamp", "Headlamp", "headlamp", "Console of the cluster"),
        ("hubble", "Hubble", "cilium", "Network flows, live"),
    ) if getattr(answers, row[0], True)]


def sign_ins(answers: Answers, domain: str) -> list[dict]:
    """How to enter each application: address, user, and whose password NOAH
    recorded. `secret` None: the account is the one of Authentik."""
    accounts = {
        "authentik": [("", "akadmin", "authentik", "This account opens every application below.")],
        "nextcloud": [("", "akadmin", None, ""),
                      ("/login?direct=1", "admin", "nextcloud", "Local account, for when Authentik is down.")],
        "stalwart": [("/account/", f"akadmin@{domain}", None, "The mailbox."),
                     ("/admin/", "admin", "stalwart", "Mail server console, for when Authentik is down.")],
        "jitsi": [("", "akadmin", None, "To open a meeting. Guests need no account.")],
    }
    return [{"key": key, "name": name, "url": f"https://{host}.{domain}{path}", "user": user,
             "secret": secret, "note": note}
            for key, name, host, _ in applications(answers)
            for path, user, secret, note in accounts.get(key, [("", "akadmin", None, "")])]


def duration(seconds: float) -> str:
    seconds = round(seconds)
    if seconds < 60:
        return f"{seconds} s"
    if seconds < 3600:
        return f"{seconds // 60} min {seconds % 60:02d} s"
    return f"{seconds // 3600} h {seconds % 3600 // 60:02d} min"


class Installer:
    def __init__(self, root: Path, port: int):
        self.root, self.port = root, port
        self.jobs = Jobs(root)
        self.hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        self.sessions: dict[str, float] = {}
        self.github_token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GIT_TOKEN") or ""
        self.login_token = secrets.token_urlsafe(32)
        self.templates = Environment(loader=FileSystemLoader(HERE / "templates"), autoescape=True,
                                     undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True)
        self.templates.filters |= {
            "clock": lambda at: f"{datetime.fromtimestamp(at):%H:%M:%S}",
            "day": lambda at: f"{datetime.fromtimestamp(at):%A %-d %B %Y}",
            "iso": lambda at: datetime.fromtimestamp(at).astimezone().isoformat(timespec="seconds"),
            "duration": duration}
        self.templates.filters["when"] = lambda iso: datetime.fromisoformat(iso).astimezone().strftime("%d %b, %H:%M")

    # --- plumbing ---

    def login_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/login?token={self.login_token}"

    def page(self, name: str, *, status: int = 200, **context) -> web.Response:
        text = self.templates.get_template(f"{name}.html").render(
            **{"stages": STAGES, "stage": name, "stage_ids": [s[0] for s in STAGES], "errors": {},
               "restorable": [app for app in RESTORE if getattr(self.answers(), app, True)], **context})
        return web.Response(text=text, content_type="text/html", status=status)

    def answers(self) -> Answers:
        return load_answers(answers_file(self.root))

    async def command(self, *args: str, stdin: str = "", script: str = "noah.py") -> tuple[bool, str]:
        """A short NOAH command. Secrets go through its standard input."""
        def run():
            result = subprocess.run(
                [sys.executable, script, *args], cwd=self.root, input=stdin, text=True,
                capture_output=True, timeout=120, check=False,
                env={**os.environ, "NOAH_NON_INTERACTIVE": "1"})
            lines = (result.stderr or result.stdout).strip().splitlines()
            return result.returncode == 0, lines[-1] if lines else ""
        return await asyncio.to_thread(run)

    def last_job(self, *names: str) -> dict | None:
        return next((job for job in self.jobs.list() if job["name"] in names), None)

    # --- sign-in ---

    async def login(self, request: web.Request) -> web.Response:
        given = request.query.get("token", "")
        if not secrets.compare_digest(given.encode(), self.login_token.encode()):
            return self.page("login", status=403, ok=False)
        self.login_token = secrets.token_urlsafe(32)
        session = secrets.token_urlsafe(32)
        self.sessions[session] = time.monotonic()
        # Not a redirect: a SameSite=Strict cookie is not sent along one that
        # started outside this site.
        response = self.page("login", ok=True)
        response.set_cookie(COOKIE, session, httponly=True, samesite="Strict", path="/")
        if (self.root / ".noah" / "web-address").exists():
            write_private(self.root / ".noah" / "web-address", self.login_url())
        click.echo(f"Signed in. For another browser: {self.login_url()}")
        return response

    # --- dashboard ---

    async def dashboard(self, request: web.Request) -> web.Response:
        store = await asyncio.to_thread(fresh_store, self.root)
        deployed = bool(store and store.is_cluster_deployed())
        answers = self.answers()
        domain = (store.get_cluster_domain() if store else "") or answers.domain
        jobs = self.jobs.list()
        # An installation ends with the same check.
        check = next((j for j in jobs if j["name"] in (ACTIONS["verify"][0], INSTALL)), None)
        answered = self.last_answers(jobs)
        apps = [{"key": key, "name": name, "about": about, "host": f"{host}.{domain}",
                 "ok": answered.get(f"{host}.{domain}")} for key, name, host, about in applications(answers)]
        backed_up = {app: (self.snapshots(app)[1] or [{"time": ""}])[0]["time"]
                     for app in RESTORE if getattr(answers, app, True)}
        return self.page(
            "dashboard", deployed=deployed, domain=domain, apps=apps, backed_up=backed_up, check=check,
            where={"ovh": "OVHcloud", "aws": "AWS"}.get(deployed_target(self.root, answers), "Your own server"),
            address=store.get_node_public_ip() if store else "",
            backups=bool(store and store.get_garage_endpoint()), jobs=jobs[:6], running=next((j for j in jobs if j["state"] == "running"), None),
            busy=lock_holder(self.root), escrowed=self.escrowed(), actions=ACTIONS,
            started=answers_file(self.root).exists())

    def last_answers(self, jobs: list[dict]) -> dict[str, bool]:
        """Host name to whether it answered, at the last check that got that far."""
        for job in jobs:
            if job["name"] not in (ACTIONS["verify"][0], INSTALL) or job["state"] == "running":
                continue
            found = [e["urls"] for e in self.jobs.events(job["id"]) if e["event"] == "results"]
            # A newer check that never reached the addresses makes the older one worthless.
            return {u["url"].removeprefix("https://").strip("/"): u["ok"] for u in found[-1]} if found else {}
        return {}

    async def act(self, request: web.Request) -> web.Response:
        name = (await request.post()).get("action", "")
        if name not in ACTIONS:
            raise web.HTTPBadRequest(text="Unknown action")
        title, args = ACTIONS[name]
        return self.launch(title, [sys.executable, "noah.py", *args])

    def launch(self, name: str, command: list[str]) -> web.Response:
        tokens = {"GITHUB_TOKEN": self.github_token} if self.github_token else {}
        try:
            job = self.jobs.start(name, command, tokens)
        except Busy as exc:
            return self.page("busy", status=409, holder=str(exc))
        raise web.HTTPSeeOther(f"/jobs/{job}")

    # --- settings ---

    async def settings(self, request: web.Request) -> web.Response:
        store, answers = await asyncio.to_thread(fresh_store, self.root), self.answers()
        names = {"nextcloud": "Nextcloud", "stalwart": "Stalwart", "jitsi": "Jitsi Meet", "crowdsec": "CrowdSec"}
        return self.page(
            "settings", answers=answers, github=bool(self.github_token), escrowed=self.escrowed(),
            deployed=bool(store and store.is_cluster_deployed()),
            domain=(store.get_cluster_domain() if store else None) or answers.domain,
            address=store.get_node_public_ip() if store else "",
            backups=bool(store and store.get_garage_endpoint()),
            applications=["Authentik", "Headlamp", "Hubble",
                          *(title for name, title in names.items() if getattr(answers, name))])

    async def activity(self, request: web.Request) -> web.Response:
        busy = bool(lock_holder(self.root)) or any(j["state"] == "running" for j in self.jobs.list())
        runs = await asyncio.to_thread(history.read, self.root, busy)
        return self.page("activity", runs=runs[:HISTORY_SHOWN], more=len(runs) > HISTORY_SHOWN,
                         zone=datetime.now().astimezone().tzname())

    # --- the seven screens ---

    async def workstation(self, request: web.Request, error: str = "") -> web.Response:
        found = await asyncio.to_thread(checks.workstation, self.root)
        return self.page("workstation", checks=found, error=error,
                         tools_missing=any(c.detail.startswith("Not installed.") for c in found),
                         keys_missing=any(c.id.startswith("Age/") and c.status != checks.OK for c in found),
                         blocked=any(c.status == checks.FAIL for c in found))

    async def create_keys(self, request: web.Request) -> web.Response:
        for args in (("secrets", "init"), ("garage", "admin", "init")):
            ok, message = await self.command(*args)
            if not ok:
                return await self.workstation(request, message)
        raise web.HTTPSeeOther("/install/workstation")

    async def target(self, request: web.Request) -> web.Response:
        return self.page("target", answers=self.answers())

    async def save_target(self, request: web.Request) -> web.Response:
        return await self.save(request, "target", "accounts", {
            "target", "garage_nodes", "node", "node_ip", "ssh_user", "ssh_key", "port25_lifted"})

    async def save(self, request: web.Request, page: str, following: str, names: set[str], **context):
        """Keep the answers of one screen, then go on or show what to fix."""
        form = await request.post()
        given = {}
        for field in fields(Answers):
            if field.name not in names:
                continue
            value = str(form.get(field.name, "")).strip()
            if isinstance(field.default, bool):
                given[field.name] = value == "on"
            elif isinstance(field.default, int):
                given[field.name] = int(value) if value.isdigit() else field.default
            else:
                given[field.name] = value or field.default
        answers = replace(self.answers(), **given)
        problems = {k: v for k, v in answers.errors().items() if k in names}
        if problems:
            return self.page(page, status=422, errors=problems, answers=answers, **context)
        save_answers(self.root, answers)
        raise web.HTTPSeeOther(f"/install/{following}")

    async def accounts(self, request: web.Request, error: tuple[str, str] = ("", "")) -> web.Response:
        def recorded():
            from Scripts.garage.admin_store import (
                GarageAdminStore,
                get_cloud_credentials,
            )
            store = fresh_store(self.root)
            cloudflare = bool(store and store.get_service_secrets("cloudflare").get("api_token"))
            admin = (self.root / "Secrets" / "garage-admin.enc.yaml").exists()
            cloud = bool(admin and get_cloud_credentials(GarageAdminStore(self.root), answers.target))
            return cloudflare, cloud
        answers = self.answers()
        cloudflare, cloud = await asyncio.to_thread(recorded)
        try:
            repository = "/".join(checks.origin(self.root)[1:])
        except (click.ClickException, ValueError):
            repository = ""
        return self.page("accounts", status=422 if error[0] else 200, answers=answers,
                         cloudflare=cloudflare, cloud=cloud, github=bool(self.github_token),
                         repository=repository, failed=error[0], error=error[1])

    async def save_account(self, request: web.Request) -> web.Response:
        """Test, then record. Nothing entered here is ever sent back."""
        if holder := lock_holder(self.root):  # a running command may be writing the stores
            return self.page("busy", status=409, holder=holder)
        form = {k: str(v).strip() for k, v in (await request.post()).items()}
        account, target = request.match_info["account"], self.answers().target
        ok, message = True, ""
        try:
            if account == "cloudflare":
                await asyncio.to_thread(dns.cloudflare_zones, form.get("token", ""))
                ok, message = await self.command("--stdin", stdin=form["token"],
                                                 script="Scripts/security/set_cloudflare_token.py")
            elif account == "github":
                await asyncio.to_thread(checks.github_token, self.root, form.get("token", ""))
                self.github_token = form["token"]  # memory only: asked again after a restart
            elif account == "cloud" and target in ("ovh", "aws"):
                test, names = {
                    "ovh": (checks.ovh_project, ("client_id", "client_secret", "project_service")),
                    "aws": (checks.aws_account, ("access_key_id", "secret_access_key", "region")),
                }[target]
                values = {name: form.get(name, "") for name in names}
                await asyncio.to_thread(test, *values.values())
                ok, message = await self.command("garage", "admin", "set-cloud", f"--provider={target}",
                                                 "--stdin", stdin=json.dumps(values))
            else:
                raise web.HTTPNotFound
        except ValueError as exc:
            ok, message = False, str(exc)
        except (requests.RequestException, click.ClickException, subprocess.TimeoutExpired):
            ok, message = False, "No answer. Check the connection of this machine and try again."
        if not ok:
            return await self.accounts(request, (account, message))
        raise web.HTTPSeeOther("/install/accounts")

    async def zones(self) -> list[str]:
        def read():
            store = fresh_store(self.root)
            token = store.get_service_secrets("cloudflare").get("api_token") if store else None
            try:
                return sorted(dns.cloudflare_zones(token)) if token else []
            except (ValueError, requests.RequestException):
                return []
        return await asyncio.to_thread(read)

    async def services(self, request: web.Request) -> web.Response:
        return self.page("services", answers=self.answers(), zones=await self.zones(),
                         deployed=await asyncio.to_thread(cluster_deployed, self.root))

    async def save_services(self, request: web.Request) -> web.Response:
        return await self.save(
            request, "services", "review", {"domain", "operator_cidr", "seen_ip", *SERVICES},
            zones=await self.zones(), deployed=await asyncio.to_thread(cluster_deployed, self.root))

    async def my_address(self, request: web.Request) -> web.Response:
        try:
            return web.json_response({"ip": await asyncio.to_thread(checks.public_ip)})
        except (requests.RequestException, KeyError, ValueError):
            return web.json_response({"error": "No answer from Cloudflare."}, status=502)

    async def review(self, request: web.Request) -> web.Response:
        answers = self.answers()
        problems = answers.errors()
        if problems:
            wrong = {"target", "garage_nodes", "node", "node_ip", "ssh_user", "ssh_key"} & set(problems)
            raise web.HTTPSeeOther("/install/target" if wrong else "/install/services")
        found = await asyncio.to_thread(checks.before_spending, self.root, answers,
                                        bool(self.github_token))
        journal, steps = Journal(self.root, answers), steps_for(answers, self.root)
        ready = await asyncio.to_thread(
            lambda: all(journal.done(s) for s in steps if s.prepare))
        plan = plan_file(self.root, answers)
        try:
            commits = await asyncio.to_thread(waiting_commits, self.root)
        except click.ClickException:
            commits = []  # said by the repository check
        return self.page("review", answers=answers, checks=found, ready=ready,
                         blocked=any(c.status == checks.FAIL for c in found),
                         changes=read_plan(plan), digest=plan_digest(plan), commits=commits,
                         created=inventory_file(self.root, answers).exists(),
                         records=sorted(checks.published_records(answers), key=lambda r: (r[1], r[0])),
                         steps=[s for s in steps if not s.prepare])

    async def prepare(self, request: web.Request) -> web.Response:
        return self.launch(PREPARE, [sys.executable, "noah.py", "install", "--prepare"])

    async def install(self, request: web.Request) -> web.Response:
        digest = (await request.post()).get("digest", "")
        # Compared again by the command itself, with the plan it is about to apply.
        return self.launch(INSTALL, [sys.executable, "noah.py", "install",
                                     f"--approved-plan={digest or 'none'}"])

    async def current_run(self, request: web.Request) -> web.Response:
        job = self.last_job(INSTALL, PREPARE)
        raise web.HTTPSeeOther(f"/jobs/{job['id']}" if job else "/install/review")

    async def finish(self, request: web.Request, error: str = "") -> web.Response:
        answers = self.answers()
        # Same answers as the first time: a default would close ports or remove machines.
        plan = next((s for s in steps_for(answers, self.root) if s.id == "plan"), None)
        reverse_dns = " ".join([*(f"{k}={v}" for k, v in plan.env.items()), "python3 noah.py garage infra apply",
                                *(a for a in plan.args[3:] if not a.startswith("--out="))]) if plan else ""
        return self.page("finish", reverse_dns=reverse_dns, status=422 if error else 200, answers=answers, error=error,
                         links=[(name, f"https://{host}.{answers.domain}")
                                for _, name, host, _ in applications(answers)],
                         deployed=await asyncio.to_thread(cluster_deployed, self.root),
                         to_export=self.to_export(), escrowed=self.escrowed())

    async def access(self, request: web.Request) -> web.Response:
        store = await asyncio.to_thread(fresh_store, self.root)
        answers = self.answers()
        return self.page("access", deployed=bool(store and store.is_cluster_deployed()),
                         rows=sign_ins(answers, (store.get_cluster_domain() if store else "") or answers.domain))

    async def password(self, request: web.Request) -> web.Response:
        """One password, on request (DESIGN.md U4): these three, no other secret."""
        service = request.match_info["service"]
        if service not in PASSWORDS:
            raise web.HTTPNotFound
        store = await asyncio.to_thread(fresh_store, self.root)
        value = store.get_service_secrets(service).get(PASSWORDS[service]) if store else None
        return web.json_response({"password": value} if value else {"error": "None recorded."})

    async def export(self, request: web.Request) -> web.Response:
        form = await request.post()
        domain = str(form.get("domain", ""))
        if domain not in DOMAINS:
            raise web.HTTPBadRequest(text="Unknown set of keys")
        passphrase = str(form.get("passphrase", ""))
        if passphrase != form.get("again"):
            return await self.finish(request, "The two passphrases differ.")
        with tempfile.TemporaryDirectory(prefix="noah-export-") as folder:
            output = Path(folder) / "noah-keys.age"
            ok, message = await self.command("setup", "export-keys", domain, str(output), "--passphrase-stdin",
                                             stdin=passphrase + "\n")
            if not ok:
                return await self.finish(request, message.removeprefix("Error: "))
            data = output.read_bytes()
        (self.root / ".noah" / f"exported-{domain}").touch(mode=0o600)
        name = f"noah-{domain}-keys-{self.answers().domain}-{datetime.now():%Y%m%d}.age"
        return web.Response(body=data, content_type="application/octet-stream",
                            headers={"Content-Disposition": f'attachment; filename="{name}"'})

    def to_export(self) -> list[str]:
        """The sets of keys not downloaded yet."""
        return [d for d in DOMAINS if not (self.root / ".noah" / f"exported-{d}").exists()]

    def escrowed(self) -> bool:
        return (self.root / ".noah" / "escrowed").exists()

    async def confirm(self, request: web.Request) -> web.Response:
        form = await request.post()
        if self.to_export() or form.get("copied") != "on":
            return await self.finish(request, "Download both files and confirm that they are stored elsewhere.")
        write_private(self.root / ".noah" / "escrowed", datetime.now().isoformat())
        raise web.HTTPSeeOther("/")

    # --- what cannot be undone: the domain has to be typed ---

    def snapshots(self, app: str) -> tuple[dict | None, list[dict]]:
        """The last successful listing of the backups, and what it found, newest first."""
        job = next((j for j in self.jobs.list()
                    if j["name"] == ACTIONS[f"backup-{app}"][0] and j["state"] == "done"), None)
        found = [e["items"] for e in self.jobs.events(job["id"]) if e["event"] == "snapshots"] if job else []
        return job, sorted(found[-1], key=lambda s: s["time"], reverse=True) if found else []

    def has_backups(self) -> bool:
        store = fresh_store(self.root)
        return bool(store and store.get_garage_endpoint())

    async def restore(self, request: web.Request, error: str = "") -> web.Response:
        app = request.match_info["app"]
        if app not in RESTORE:
            raise web.HTTPNotFound
        listing, snapshots = self.snapshots(app)
        domain = await asyncio.to_thread(recorded_domain, self.root, self.answers())
        return self.page("restore", status=422 if error else 200, app=app, error=error, domain=domain,
                         listing=listing, snapshots=snapshots, backups=await asyncio.to_thread(self.has_backups))

    async def start_restore(self, request: web.Request) -> web.Response:
        app, form = request.match_info["app"], await request.post()
        if app not in RESTORE:
            raise web.HTTPNotFound
        domain = await asyncio.to_thread(recorded_domain, self.root, self.answers())
        snapshot = form.get("snapshot", "")
        if snapshot not in [s["id"] for s in self.snapshots(app)[1]]:
            return await self.restore(request, "Choose a backup.")
        if not domain or str(form.get("domain", "")).strip() != domain:
            return await self.restore(request, "This is not the domain of the platform. Nothing was changed.")
        return self.launch(RESTORE[app], [sys.executable, "noah.py", "backup", "restore", app,
                                          f"--snapshot={snapshot}", "--yes"])

    async def remove(self, request: web.Request, error: str = "") -> web.Response:
        def read():
            answers = self.answers()
            target, domain = deployed_target(self.root, answers), recorded_domain(self.root, answers)
            store, records = fresh_store(self.root), None
            token = store.get_service_secrets("cloudflare").get("api_token") if store else None
            if target and domain and token:
                try:
                    records = dns.owned_records(dns.read_records(token, domain)[1], domain)
                except (ValueError, requests.RequestException):
                    pass  # said on the page
            return target, domain, records
        target, domain, records = await asyncio.to_thread(read)
        return self.page("remove", status=422 if error else 200, target=target, domain=domain,
                         records=records, error=error, escrowed=self.escrowed())

    async def start_remove(self, request: web.Request) -> web.Response:
        typed = str((await request.post()).get("domain", "")).strip()
        domain = await asyncio.to_thread(recorded_domain, self.root, self.answers())
        if not domain or typed != domain:
            return await self.remove(request, "This is not the domain of the platform. Nothing was deleted.")
        # Compared again by the command, with the domain recorded at that moment.
        return self.launch(REMOVE, [sys.executable, "noah.py", "uninstall", f"--confirm-domain={typed}"])

    # --- jobs ---

    def job(self, request: web.Request) -> dict:
        job = self.jobs.get(request.match_info["job"])
        if not job:
            raise web.HTTPNotFound
        return job

    def progress(self, job: dict) -> dict:
        """What the page shows, from the events: steps, current task, errors."""
        steps, task, errors, waiting = [], "", [], None
        if job["name"] in (INSTALL, PREPARE):
            answers = self.answers()
            steps = [{"id": s.id, "title": s.title, "status": "todo"} for s in steps_for(answers, self.root)
                     if s.prepare or job["name"] == INSTALL]
        elif job["name"] == REMOVE:
            steps = [{"id": s.id, "title": s.title, "status": "todo"} for s in uninstall_steps("", "")]
        for event in self.jobs.events(job["id"]):
            kind = event["event"]
            if kind == "step":
                for step in steps:
                    if step["id"] == event["id"]:
                        step["status"] = event["status"]
                        key = "since" if event["status"] == "running" else "until"
                        step[key] = event["at"]
                task, waiting = "", None
            elif kind in ("phase", "task"):
                task = event["name"]
            elif kind == "waiting":
                waiting = event
            elif kind == "error":
                errors.append(event)
        for step in steps:  # stopped without a word
            if step["status"] == "running" and job["state"] != "running":
                step["status"] = "stopped"
        return {"state": job["state"], "steps": steps, "task": task, "errors": errors, "waiting": waiting}

    async def show_job(self, request: web.Request) -> web.Response:
        job = self.job(request)
        restored = next((app for app, name in RESTORE.items() if name == job["name"]), "")
        listed = next((app for app in RESTORE if ACTIONS[f"backup-{app}"][0] == job["name"]), "")
        return self.page("job", restored=restored, listed=listed, is_remove=job["name"] == REMOVE, stage="run" if job["name"] in (INSTALL, PREPARE) else "job", job=job, progress=self.progress(job), log=self.jobs.log(job["id"]),
                         cancelling=(self.jobs.folder / job["id"] / "cancelled").exists(),
                         is_install=job["name"] == INSTALL, is_prepare=job["name"] == PREPARE)

    async def poll_job(self, request: web.Request) -> web.Response:
        job = self.job(request)
        offset = request.query.get("offset", "0")
        # State first: a log read after the end is complete.
        progress = self.progress(job)
        text, position = self.jobs.log(job["id"], int(offset) if offset.isdigit() else 0)
        return web.json_response({**progress, "log": text, "offset": position})

    async def cancel_job(self, request: web.Request) -> web.Response:
        job = self.job(request)
        if job["name"] in RESTORE.values():
            raise web.HTTPConflict(text="A restore cannot be stopped half-way.")
        self.jobs.cancel(job["id"])
        raise web.HTTPSeeOther(f"/jobs/{job['id']}")


def _guard(installer: Installer):
    """Listening on 127.0.0.1 does not keep other sites of the same browser out."""
    @web.middleware
    async def middleware(request: web.Request, handler):
        if request.headers.get("Host", "") not in installer.hosts:
            return web.Response(status=421, text="Unknown host", headers=HEADERS)
        open_to_all = request.path == "/login" or request.path.startswith("/static/")
        if not open_to_all:
            now, session = time.monotonic(), request.cookies.get(COOKIE, "")
            if now - installer.sessions.get(session, -IDLE_SECONDS) >= IDLE_SECONDS:
                installer.sessions.pop(session, None)
                response = installer.page("login", status=401, ok=False)
                response.headers.update(HEADERS)
                return response
            installer.sessions[session] = now
        if request.method not in ("GET", "HEAD") and \
                request.headers.get("Origin", "").removeprefix("http://") not in installer.hosts:
            return web.Response(status=403, text="Request from another site", headers=HEADERS)
        try:
            response = await handler(request)
        except web.HTTPException as exc:
            exc.headers.update(HEADERS)
            raise
        response.headers.update(HEADERS)
        return response
    return middleware


def make_app(root: Path, port: int) -> tuple[web.Application, Installer]:
    installer = Installer(root, port)
    i = installer
    app = web.Application(middlewares=[_guard(installer)])
    app.add_routes([
        web.get("/login", i.login), web.get("/", i.dashboard), web.post("/jobs", i.act),
        web.get("/install/workstation", i.workstation), web.post("/install/keys", i.create_keys),
        web.get("/install/target", i.target), web.post("/install/target", i.save_target),
        web.get("/install/accounts", i.accounts), web.post("/install/accounts/{account}", i.save_account),
        web.get("/install/services", i.services), web.post("/install/services", i.save_services),
        web.post("/api/my-address", i.my_address),
        web.get("/install/review", i.review), web.post("/install/prepare", i.prepare),
        web.get("/install/run", i.current_run), web.post("/install/run", i.install),
        web.get("/install/finish", i.finish), web.post("/api/password/{service}", i.password),
        web.get("/access", i.access),
        web.post("/install/export", i.export), web.post("/install/confirm", i.confirm),
        web.get("/restore/{app}", i.restore), web.post("/restore/{app}", i.start_restore),
        web.get("/settings", i.settings), web.get("/settings/activity", i.activity),
        web.get("/remove", i.remove), web.post("/remove", i.start_remove),
        web.get("/jobs/{job}", i.show_job), web.get("/api/jobs/{job}", i.poll_job),
        web.post("/jobs/{job}/cancel", i.cancel_job),
        web.static("/static", HERE / "static"),
    ])
    return app, installer


def _open_browser(url: str) -> None:
    """Through a private file: a URL given to the browser shows in the process list."""
    descriptor, path = tempfile.mkstemp(prefix="noah-", suffix=".html")
    with os.fdopen(descriptor, "w") as page:
        page.write(f'<!doctype html><meta http-equiv="refresh" content="0;url={url}">')
    webbrowser.open(Path(path).as_uri())
    asyncio.get_running_loop().call_later(30, lambda: Path(path).unlink(missing_ok=True))


def _wait_for_jobs(jobs: Jobs) -> None:
    """A container ends with its first process, and takes a running job with it."""
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    running = next((j for j in jobs.list() if j["state"] == "running"), None)
    if running:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        click.echo(f"\nThe page is closed, not the work: {running['name']} goes on, and this container "
                   "stops after it.\nTo follow it, run `container/noah web` in another terminal.")
    while running and jobs.get(running["id"])["state"] == "running":
        time.sleep(1)


def serve(root: Path, port: int, open_browser: bool = True) -> None:
    app, installer = make_app(root, port)
    address = state_dir(root) / "web-address"
    in_container = bool(os.environ.get("NOAH_CONTAINER"))
    if in_container and hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, signal.SIG_IGN)  # the SSH session that started it was lost

    async def announce(_):
        write_private(address, installer.login_url())
        click.echo(f"NOAH installer, on this machine only:\n\n  {installer.login_url()}\n")
        click.echo(f"From another machine: ssh -L {port}:127.0.0.1:{port} <user>@<this machine>, "
                   "then the same address.\nCtrl-C stops this page, not a running installation.")
        if open_browser and not in_container and not os.environ.get("SSH_CONNECTION"):
            _open_browser(installer.login_url())

    app.on_startup.append(announce)
    probe = socket.socket()
    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        probe.bind(("127.0.0.1", port))
    except OSError as exc:
        if address.exists():
            click.echo(f"Already open. Sign in with this address:\n\n  {address.read_text()}\n")
            return
        raise click.ClickException(f"Port {port} is not available ({exc.strerror}). Else: --port.") from exc
    finally:
        probe.close()
    try:
        # access_log=None: it would record the sign-in address.
        web.run_app(app, host="127.0.0.1", port=port, print=None, access_log=None)
    finally:
        address.unlink(missing_ok=True)
    if in_container:
        _wait_for_jobs(installer.jobs)
