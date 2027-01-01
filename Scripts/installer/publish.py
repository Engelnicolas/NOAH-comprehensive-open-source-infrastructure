# SPDX-License-Identifier: AGPL-3.0-or-later
"""`setup publish`: commit gitops/, and nothing else, then push."""

import os
import subprocess
from pathlib import Path

import click

from Scripts.utils.unattended import agree


def git(root: Path, *args: str, check: bool = True) -> str:
    result = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True,
                            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"}, check=False)
    if check and result.returncode:
        raise click.ClickException(f"git {args[0]} failed: {result.stderr.strip()}")
    return result.stdout.strip()


def waiting_commits(root: Path) -> list[str]:
    """Local commits a push would take along."""
    return git(root, "log", "--oneline", "origin/main..HEAD").splitlines()


def publish_gitops(root: Path, yes: bool = False) -> None:
    """Flux deploys what is on the branch: the commit must be pushed."""
    branch = git(root, "rev-parse", "--abbrev-ref", "HEAD")
    if branch != "main":
        raise click.ClickException(
            f"The current branch is {branch}, and Flux reads `main` "
            "(clusters/production/noah-source.yaml). Switch to main first.")
    changes = git(root, "status", "--porcelain", "--", "gitops")
    if changes:
        click.echo("Changes to publish:\n" + changes)
    ahead = "\n".join(waiting_commits(root))
    if ahead:
        click.echo("Commits not pushed yet, which leave too:\n" + ahead)
    if not changes and not ahead:
        click.echo("✅ Nothing to publish: gitops/ is already on origin/main.")
        return
    if not yes and not agree("Commit gitops/ and push to origin/main?", "--yes"):
        raise click.Abort()
    if changes:
        git(root, "add", "--", "gitops")
        exposed = [name for name in
                   git(root, "diff", "--cached", "--name-only", "--diff-filter=d", "--", "gitops").splitlines()
                   if name.endswith((".enc.yaml", ".enc.yml"))
                   and "\nsops:" not in git(root, "show", f":{name}")]
        if exposed:
            git(root, "reset", "-q", "--", "gitops")
            raise click.ClickException(f"Not encrypted, so not committed: {', '.join(exposed)}")
        git(root, "commit", "-m", "chore: update GitOps configuration", "--", "gitops")
    git(root, "push", "origin", "HEAD:main")
    click.echo("✅ Published to origin/main.")
