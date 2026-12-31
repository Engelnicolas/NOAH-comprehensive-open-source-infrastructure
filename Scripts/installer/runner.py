# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run the steps of an installation, one NOAH command after the other."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import time
from collections.abc import Callable
from pathlib import Path

import click

from Scripts.installer.checks import FAIL, before_spending
from Scripts.installer.steps import Answers, Journal, plan_file, steps_for
from Scripts.utils.unattended import emit, run_to_completion

#: Exit code of an installation stopped before creating machines.
NOT_APPROVED = 3


def plan_digest(plan: Path) -> str:
    """Identifies the exact plan that was shown (DESIGN.md U7)."""
    return hashlib.sha256(plan.read_bytes()).hexdigest() if plan.exists() else ""


def read_plan(plan: Path) -> list[dict]:
    """What the saved plan changes: written beside it by `garage infra plan --out`."""
    summary = plan.with_suffix(".json")
    return json.loads(summary.read_text()) if plan.exists() and summary.exists() else []


def wait_for_ssh(address: str, timeout: int = 300) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            socket.create_connection((address, 22), timeout=5).close()
            return True
        except OSError:
            time.sleep(3)
    return False


def run_install(root: Path, answers: Answers, *, prepare: bool = False,
                approve: Callable[[Path], bool]) -> int:
    """Run what is left to do. `prepare` stops before anything is created.

    `approve` receives the saved plan and says whether to create its machines.
    """
    failed = [c for c in before_spending(root, answers) if c.status == FAIL]
    for check in failed:
        click.echo(f"✗ {check.title}: {check.detail}", err=True)
    if failed:
        emit("blocked", checks=[c.id for c in failed])
        click.echo("\nNothing was created. Fix the points above and run it again.", err=True)
        return 1

    journal = Journal(root, answers)
    wanted = [s.id for s in steps_for(answers, root) if s.prepare or not prepare]
    for step_id in wanted:
        # Read again each time: creating the machines gives the addresses.
        step = next(s for s in steps_for(answers, root) if s.id == step_id)
        if not step.always and journal.done(step):
            click.echo(f"\n✔ {step.title}: already done")
            emit("step", id=step.id, status="skipped")
            continue
        if step.id == "apply" and not approve(plan_file(root, answers)):
            emit("step", id=step.id, status="waiting")
            click.echo("\nThe plan was not approved: nothing was created.", err=True)
            return NOT_APPROVED

        click.echo(click.style(f"\n▶ {step.title}", bold=True))
        click.echo(f"  python3 noah.py {' '.join(step.args)}")
        emit("step", id=step.id, status="running")
        if step.node and not wait_for_ssh(step.node):
            click.echo(f"{step.node} does not answer on port 22 after 5 minutes.", err=True)
            code = 1
        else:
            code = run_to_completion(step.command, cwd=root, env={**os.environ, **step.env})
        if step.id == "apply":
            # Used, or no longer matching what exists after a partial failure.
            plan_file(root, answers).unlink(missing_ok=True)
        if code == 0:
            journal.record(step)
            emit("step", id=step.id, status="done")
        elif step.optional:
            emit("step", id=step.id, status="warning")
        else:
            emit("step", id=step.id, status="failed")
            click.echo(f"\n✗ {step.title} failed. Run the installation again: it resumes here.", err=True)
            return code
    if not prepare:
        click.echo("\n✔ NOAH is installed.")
        click.echo("  Copy the keys off this machine now, in two files kept apart:\n"
                   "    python3 noah.py setup export-keys cluster <file>\n"
                   "    python3 noah.py setup export-keys storage <file>")
    return 0
