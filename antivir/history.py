"""Trvalá historie událostí (data_dir/events.jsonl)."""

from __future__ import annotations

import json
import os
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path

from .config import data_dir

MAX_BYTES = 2 * 1024 * 1024
KEEP_LINES = 5000


@dataclass
class Event:
    time: float
    level: str  # malware / suspicious / warn / info
    source: str
    text: str
    obj: str = ""
    action: str = ""


class EventHistory:
    def __init__(self, path: Path | None = None):
        self.path = path or (data_dir() / "events.jsonl")
        self._lock = threading.Lock()

    def add(self, level: str, source: str, text: str, obj: str = "", action: str = "",
            when: float | None = None) -> Event:
        event = Event(when if when is not None else time.time(), level, source, text, obj, action)
        line = json.dumps(asdict(event), ensure_ascii=False) + "\n"
        with self._lock:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(line)
                if self.path.stat().st_size > MAX_BYTES:
                    self._trim()
            except OSError:
                pass
        return event

    def _trim(self) -> None:
        with open(self.path, encoding="utf-8", errors="ignore") as fh:
            lines = deque(fh, maxlen=KEEP_LINES)
        tmp = self.path.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.writelines(lines)
        os.replace(tmp, self.path)

    def recent(self, limit: int = 500, since: float | None = None) -> list[Event]:
        """Nejnovější události (nejstarší první)."""
        with self._lock:
            try:
                with open(self.path, encoding="utf-8", errors="ignore") as fh:
                    lines = deque(fh, maxlen=KEEP_LINES)
            except OSError:
                return []
        events = []
        for line in lines:
            try:
                d = json.loads(line)
                ev = Event(float(d["time"]), str(d["level"]), str(d["source"]), str(d["text"]),
                           str(d.get("obj", "")), str(d.get("action", "")))
            except (ValueError, KeyError, TypeError):
                continue
            if since is None or ev.time >= since:
                events.append(ev)
        return events[-limit:]

    def clear(self) -> None:
        with self._lock:
            try:
                self.path.unlink()
            except OSError:
                pass

    def summary(self, since: float) -> dict[str, int]:
        counts: dict[str, int] = {}
        for ev in self.recent(KEEP_LINES, since):
            counts[ev.level] = counts.get(ev.level, 0) + 1
        return counts
