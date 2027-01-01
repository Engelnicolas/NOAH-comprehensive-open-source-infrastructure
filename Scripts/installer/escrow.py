# SPDX-License-Identifier: AGPL-3.0-or-later
"""`setup export-keys`: what is needed to run or restore a platform from another
machine, encrypted by a passphrase. One file per domain: together, they would undo
the separation between the cluster and its storage."""

import fcntl
import io
import os
import subprocess
import tarfile
import termios
from pathlib import Path

import click

DOMAINS = {
    "cluster": ("Age/keys.txt", "Age/flux-deploy-key*", "Secrets/canonical-secrets.enc.yaml",
                ".sops.yaml", ".noah/answers.json"),
    "storage": ("Age/garage-admin.txt", "Secrets/garage-admin.enc.yaml",
                "Infra/*/terraform.tfstate", "Infra/*/infra-inventory.json"),
}
README = """NOAH keys and state, {domain} part. Keep it away from the platform, from this
machine and from the other part.

To use it: clone the NOAH repository of this installation, then from its root
    age -d <this file> | tar -x
"""
MIN_PASSPHRASE = 12


def export_keys(root: Path, domain: str, output: Path, passphrase: str) -> list[str]:
    """Write the archive with `age -p`, so `age -d` alone opens it. Return its contents."""
    if len(passphrase) < MIN_PASSPHRASE:
        raise click.UsageError(f"The passphrase needs at least {MIN_PASSPHRASE} characters.")
    paths = [p for pattern in DOMAINS[domain] for p in sorted(root.glob(pattern))]
    if not paths:
        raise click.ClickException(f"There is no {domain} key on this machine yet.")
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        text = README.format(domain=domain).encode()
        note = tarfile.TarInfo(f"NOAH-{domain}-keys.txt")
        note.size = len(text)
        tar.addfile(note, io.BytesIO(text))
        for path in paths:
            tar.add(path, arcname=str(path.relative_to(root)))
        names = [m.name for m in tar.getmembers() if m.isfile()]

    # age reads a passphrase from a terminal only: give it one of its own. The
    # clear archive goes through a pipe and never touches the disk.
    ours, theirs = os.openpty()
    settings = termios.tcgetattr(theirs)
    settings[3] &= ~termios.ECHO
    termios.tcsetattr(theirs, termios.TCSANOW, settings)
    temporary = output.with_name(f".{output.name}.new")
    temporary.unlink(missing_ok=True)
    try:
        process = subprocess.Popen(
            ["age", "-p", "-o", str(temporary)], stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, start_new_session=True,
            pass_fds=(theirs,), preexec_fn=lambda: fcntl.ioctl(theirs, termios.TIOCSCTTY, 0))  # noqa: PLW1509
        os.write(ours, f"{passphrase}\n{passphrase}\n".encode())
        _, error = process.communicate(archive.getvalue(), timeout=60)
        if process.returncode:
            raise click.ClickException(f"age failed: {error.decode(errors='replace').strip()}")
        temporary.chmod(0o600)
        temporary.replace(output)
    finally:
        os.close(ours)
        os.close(theirs)
        temporary.unlink(missing_ok=True)
    return names
