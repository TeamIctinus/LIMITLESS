"""Terminal event watcher: tails the JSONL store without a server.

``limitless watch`` uses this module, so seeing live activity and enforcement
decisions needs no Flask process and no browser.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import event_schema


@dataclass
class WatchState:
    """Byte offsets for each event file, so only new lines are returned."""

    offsets: dict[Path, int] = field(default_factory=dict)


def event_files(
    home: Optional[os.PathLike[str] | str] = None,
) -> list[Path]:
    directory = event_schema.events_dir(home)

    if not directory.exists():
        return []

    return sorted(directory.glob("*.jsonl"))


def _read_complete_lines(path: Path, offset: int) -> tuple[list[str], int]:
    try:
        with path.open("rb") as handle:
            handle.seek(offset)
            chunk = handle.read()
    except OSError:
        return [], offset

    if not chunk:
        return [], offset

    end = chunk.rfind(b"\n")

    if end == -1:
        # Wait for the append to finish the line.
        return [], offset

    complete = chunk[: end + 1]
    text = complete.decode("utf-8", errors="replace")
    return text.splitlines(), offset + len(complete)


def read_new_events(
    state: WatchState,
    home: Optional[os.PathLike[str] | str] = None,
) -> list[Any]:
    """Return newly appended, schema-valid events across all agent files."""

    events: list[Any] = []

    for path in event_files(home):
        try:
            size = path.stat().st_size
        except OSError:
            continue

        offset = state.offsets.get(path, 0)

        # A rewritten or truncated file starts over.  A replacement can be
        # longer than the old file, so also verify the saved offset still sits
        # on a line boundary.  shortcut: a same-size replacement is not
        # detected; upgrade to an inode/ctime fingerprint if that matters.
        if size < offset:
            offset = 0
        elif offset > 0:
            try:
                with path.open("rb") as handle:
                    handle.seek(offset - 1)

                    if handle.read(1) != b"\n":
                        offset = 0
            except OSError:
                continue

        lines, new_offset = _read_complete_lines(path, offset)
        state.offsets[path] = new_offset

        for line in lines:
            line = line.strip()

            if not line:
                continue

            try:
                events.append(event_schema.parse_event(line))
            except ValueError:
                continue

    events.sort(key=lambda event: (event.timestamp, event.agent_id))
    return events


def format_event(event: Any) -> str:
    """One plain terminal line per event."""

    timestamp = str(event.timestamp or "")
    clock = timestamp[11:19] if len(timestamp) >= 19 else timestamp
    action = event.action or "-"
    decision = event.decision or "-"
    risk = event.risk or "-"
    target = event.target or ""
    marker = "  ENFORCED" if event.enforced else ""

    return (
        f"{clock}  {event.agent_id:<12} {action:<11} "
        f"{decision:<6} {risk:<8} {target}{marker}"
    ).rstrip()
