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
NOAH — welcome mail to the administrator, which is also the mail server's first test.

Sent through the in-cluster relay from the Authentik worker, one of the two
workloads its network policy admits, so no new flow is opened. Delivery is read
in Stalwart's own log: "accepted" by SMTP only means queued.

It carries addresses and account names, NEVER a password: a mailbox keeps them
in clear for years, and passwords stay in the canonical store.
"""
from __future__ import annotations

import subprocess
import time
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path

import click  # type: ignore

_RELAY = "stalwart.stalwart.svc.cluster.local"
_SEND = (
    "import email,email.policy,smtplib,sys;"
    "m=email.message_from_bytes(sys.stdin.buffer.read(),policy=email.policy.SMTP);"
    f"s=smtplib.SMTP('{_RELAY}',2525,timeout=30);s.send_message(m);s.quit()"
)
_SSO = "akadmin, through Authentik"


def _services(domain: str, apps: set[str]) -> list[tuple[str, str, str]]:
    """(service, address, account) for what this deployment runs."""
    rows = [
        ("Authentik", f"https://auth.{domain}", "akadmin"),
        ("Headlamp", f"https://headlamp.{domain}", _SSO),
        ("Cilium GUI", f"https://cilium.{domain}", _SSO),
    ]
    if "nextcloud" in apps:
        rows.append(("Nextcloud", f"https://nextcloud.{domain}", f"{_SSO}; or local account admin"))
    rows += [
        ("Mail", f"https://mail.{domain}/account/", f"akadmin@{domain}, through Authentik"),
        ("Mail console", f"https://mail.{domain}/admin/",
         f"akadmin@{domain}, through Authentik; or local account admin"),
    ]
    if "jitsi" in apps:
        rows.append(("Jitsi Meet", f"https://meet.{domain}/<room>", f"{_SSO}; guests need no account"))
    return rows


def compose(domain: str, apps: set[str]) -> EmailMessage:
    message = EmailMessage()
    message["From"] = f"NOAH <noah@{domain}>"
    message["To"] = f"akadmin@{domain}"
    message["Subject"] = f"NOAH is deployed on {domain}"
    message["Date"] = formatdate()
    message["Message-ID"] = make_msgid(domain=domain)
    services = "\n\n".join(f"{name}\n  {url}\n  Sign in as: {account}"
                           for name, url, account in _services(domain, apps))
    message.set_content(
        "This mailbox works: the message went through the platform's own mail server.\n\n"
        f"{services}\n\n"
        "Passwords are not in this message. On the operator workstation:\n"
        "  python3 noah.py password show-password\n\n"
        "It says nothing about mail from or to the Internet: test both with an outside address.\n"
    )
    return message


def _delivered(message_id: str, timeout: int) -> bool:
    deadline = time.monotonic() + timeout
    while True:
        logs = subprocess.run(["kubectl", "-n", "stalwart", "logs", "stalwart-0", "--since=5m"],
                              capture_output=True, text=True, check=False).stdout
        # message-ingest.ham: in the inbox. A message filed as spam does not count.
        if any("message-ingest.ham" in line and message_id in line for line in logs.splitlines()):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(2)


def send_welcome_mail(domain: str, timeout: int = 30) -> bool:
    """Send the message and report whether it reached the inbox. Never raises on
    a mail failure: the platform itself is up."""
    from Scripts.gitops.gitops_init import PROFILES, app_enabled

    gitops_dir = Path(__file__).resolve().parents[2] / "gitops"
    apps = {app for app in PROFILES["full"] if app_enabled(gitops_dir, app)}
    if "stalwart" not in apps:
        click.echo("\nNo welcome mail: Stalwart is not part of this deployment.")
        return False

    message = compose(domain, apps)
    click.echo(click.style("\n Welcome mail", bold=True))
    try:
        sent = subprocess.run(
            ["kubectl", "-n", "authentik", "exec", "-i", "deploy/authentik-worker", "--",
             "python", "-c", _SEND],
            input=message.as_bytes(), capture_output=True, timeout=60, check=False)
        error = sent.stderr.decode(errors="replace").strip() if sent.returncode else ""
    except subprocess.TimeoutExpired:
        error = "no answer from the relay in 60 s"
    if error:
        problem = f"not sent: {error.splitlines()[-1]}"
    elif _delivered(message["Message-ID"].strip("<>"), timeout):
        click.echo(click.style("   ✔", fg="green") + f"  in the inbox of {message['To']}")
        return True
    else:
        problem = "accepted, but not seen in the inbox (kubectl -n stalwart logs stalwart-0)"
    click.echo(click.style("   ✗", fg="red", bold=True) + f"  {problem}")
    click.echo("   Try again with: python3 noah.py cluster welcome-mail")
    return False
