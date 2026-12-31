# SPDX-License-Identifier: AGPL-3.0-or-later
"""Running NOAH without a keyboard: machine-readable events, questions turned
into errors, one modifying command at a time (DESIGN.md U)."""

from __future__ import annotations

import contextlib
import fcntl
import functools
import json
import os
import subprocess
import sys
from pathlib import Path

import click

EVENT_PREFIX = "::noah:: "
STATE_DIR = ".noah"


def emit(event: str, **fields) -> None:
    """One JSON line per event, beside the normal output (`noah.py --events`)."""
    if os.environ.get("NOAH_EVENTS"):
        click.echo(EVENT_PREFIX + json.dumps({"event": event, **fields}))


def non_interactive() -> bool:
    return bool(os.environ.get("NOAH_NON_INTERACTIVE"))


def ask(text: str, option: str, **kwargs):
    """click.prompt, or an error naming the option that was missing."""
    if non_interactive():
        raise click.UsageError(f"{text}: missing. Pass {option}.")
    return click.prompt(text, **kwargs)


def agree(text: str, option: str, **kwargs) -> bool:
    """click.confirm, or an error naming the option that stands for "yes"."""
    if non_interactive():
        raise click.UsageError(f"{text} Confirmation needed: pass {option}.")
    return click.confirm(text, **kwargs)


def state_dir(root: Path) -> Path:
    path = root / STATE_DIR
    path.mkdir(mode=0o700, exist_ok=True)
    return path


def lock_holder(root: Path) -> str | None:
    """The command holding the lock, or None when nothing is running."""
    path = root / STATE_DIR / "lock"
    if not path.exists():
        return None
    with path.open() as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return handle.read().strip() or "another command"
    return None


@contextlib.contextmanager
def exclusive(root: Path, command: str):
    """Hold the lock shared by the terminal and the web interface.

    `noah.py install` holds it for the commands it runs, which find
    NOAH_LOCK_HELD in their environment.
    """
    if os.environ.get("NOAH_LOCK_HELD"):
        yield
        return
    with (state_dir(root) / "lock").open("a+") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            handle.seek(0)
            raise click.ClickException(
                f"NOAH is already running `{handle.read().strip()}`. "
                "Wait for it to finish: two commands would work on the same state.") from None
        handle.truncate(0)
        handle.write(f"{command} (pid {os.getpid()})")
        handle.flush()
        os.environ["NOAH_LOCK_HELD"] = "1"
        try:
            yield
        finally:
            del os.environ["NOAH_LOCK_HELD"]


def _wrap(command: click.Command, *guards) -> None:
    callback = command.callback

    @functools.wraps(callback)
    def guarded(*args, **kwargs):
        name = click.get_current_context().command_path.partition(" ")[2]
        with contextlib.ExitStack() as stack:
            for guard in guards:
                stack.enter_context(guard(name, kwargs))
            return callback(*args, **kwargs)

    command.callback = guarded


def _record(name: str, kwargs: dict):
    from Scripts.utils.history import recorded
    # Only what cannot be a secret: the application, or the service.
    return recorded(Path.cwd(), name, str(kwargs.get("app") or kwargs.get("service") or ""))


def make_exclusive(*commands: click.Command) -> None:
    """Take the lock around each Click command, and record it in the history."""
    for command in commands:
        _wrap(command, lambda name, _: exclusive(Path.cwd(), name), _record)


def make_recorded(*commands: click.Command) -> None:
    """Record commands that change nothing, and need no lock."""
    for command in commands:
        _wrap(command, _record)


def run_to_completion(cmd: list[str], **kwargs) -> int:
    """Run *cmd* and always let it finish.

    On Ctrl-C the terminal interrupts the child too. subprocess.run would then
    kill it after 0.25 s; OpenTofu needs longer to record the machines it has
    just created, which would otherwise be billed outside the state.
    """
    process = subprocess.Popen(cmd, **kwargs)
    interrupted = False
    while True:
        try:
            code = process.wait()
            break
        except KeyboardInterrupt:
            if not interrupted:
                click.echo("\nInterrupted: waiting for the command to stop cleanly…", err=True)
            interrupted = True
    if interrupted:
        sys.exit(code or 130)
    return code
