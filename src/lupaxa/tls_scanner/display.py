"""Terminal progress and coloured result tables."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable
from typing import TextIO, cast

from rich.console import Console
from rich.progress import BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table
from rich.text import Text

_STATE_STYLE = {
    "accepted": "green",
    "rejected": "dim",
    "unavailable": "yellow",
    "connection_error": "red",
}


def _console(stream: TextIO) -> Console:
    terminal = bool(getattr(stream, "isatty", lambda: False)())
    no_colour = "NO_COLOR" in os.environ
    coloured = terminal and not no_colour
    return Console(file=stream, highlight=False, force_terminal=terminal, no_color=not coloured, color_system="standard" if coloured else None)


def render_report(result: dict[str, object], *, stream: TextIO | None = None) -> None:
    """Print the protocol table and then the cipher table."""
    console = _console(stream or sys.stdout)
    protocols = Table(title="Protocols")
    protocols.add_column("Version")
    protocols.add_column("State")
    for row in cast(list[dict[str, object]], result["protocols"]):
        state = str(row["state"])
        protocols.add_row(str(row["version"]), Text(state, style=_STATE_STYLE.get(state, "")))
    ciphers = Table(title="Ciphers")
    ciphers.add_column("Cipher")
    ciphers.add_column("Protocol")
    ciphers.add_column("State")
    for row in cast(list[dict[str, object]], result["ciphers"]):
        state = str(row["state"])
        ciphers.add_row(str(row["name"]), str(row["protocol"]), Text(state, style=_STATE_STYLE.get(state, "")))
    console.print(protocols)
    console.print(ciphers)


def run_with_progress(scan: Callable[..., dict[str, object]], host: str, port: int, timeout: float, *, accepted_only: bool = False, stream: TextIO | None = None) -> dict[str, object]:
    """Run ``scan`` and show a progress bar on a terminal stderr."""
    console = _console(stream or sys.stderr)
    progress = Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=True,
        disable=not console.is_terminal,
    )
    with progress:
        task = progress.add_task("Connecting", total=None)

        def on_progress(event: dict[str, object]) -> None:
            protocol = event.get("protocol")
            label = str(event["name"]) if protocol is None else f"{protocol} {event['name']}"
            current = event["current"]
            total = event["total"]
            if not isinstance(current, int) or not isinstance(total, int):
                return
            progress.update(task, completed=current, total=total, description=label)

        return scan(host, port=port, timeout=timeout, accepted_only=accepted_only, on_progress=on_progress)
