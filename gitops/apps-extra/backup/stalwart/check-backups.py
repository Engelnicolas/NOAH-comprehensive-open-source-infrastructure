"""Mail akadmin@<domain> when the last backup of an application is missing."""
import json
import os
import smtplib
import ssl
import sys
import urllib.request
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

ACCESS = "/var/run/secrets/kubernetes.io/serviceaccount"
RELAY = "stalwart.stalwart.svc.cluster.local"


def problems(cronjobs, now):
    """{application: what is wrong}. Read from the last SUCCESS, so a Job that never
    started counts as much as one that failed."""
    found = {}
    for item in cronjobs:
        if item["metadata"]["name"] != "backup":
            continue
        status = item.get("status", {})
        success, scheduled, created = (
            datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None
            for value in (status.get("lastSuccessfulTime"), status.get("lastScheduleTime"),
                          item["metadata"]["creationTimestamp"]))
        last = f"last success: {success:%Y-%m-%d %H:%M} UTC" if success else "no success yet"
        if scheduled and (not success or success < scheduled):
            found[item["metadata"]["namespace"]] = f"the last run failed; {last}"
        elif now - (success or created) > timedelta(hours=24):
            found[item["metadata"]["namespace"]] = f"did not run; {last}"
    return found


def compose(found, domain):
    message = EmailMessage()
    message["From"] = f"NOAH <noah@{domain}>"
    message["To"] = f"akadmin@{domain}"
    message["Subject"] = f"Backup failed on {domain}: {', '.join(sorted(found))}"
    message["Date"] = formatdate()
    message["Message-ID"] = make_msgid(domain=domain)
    lines = "\n".join(f"  {app}: {why}" for app, why in sorted(found.items()))
    message.set_content(
        f"These applications have no backup from last night:\n\n{lines}\n\n"
        "On the operator workstation, start one and read its error:\n"
        "  python3 noah.py backup run <application>\n\n"
        "This message comes back every morning until a backup succeeds.\n")
    return message


def main():
    with open(ACCESS + "/token") as f:
        token = f.read()
    request = urllib.request.Request("https://kubernetes.default.svc/apis/batch/v1/cronjobs",
                                     headers={"Authorization": "Bearer " + token})
    context = ssl.create_default_context(cafile=ACCESS + "/ca.crt")
    with urllib.request.urlopen(request, context=context, timeout=15) as reply:
        found = problems(json.load(reply)["items"], datetime.now(timezone.utc))
    print(found or "every backup is recent")
    if found:
        with smtplib.SMTP(RELAY, 2525, timeout=30) as relay:
            relay.send_message(compose(found, os.environ["DOMAIN"]))
        print("alert sent")


if __name__ == "__main__":
    sys.exit(main())
