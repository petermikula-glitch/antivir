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


# --------------------------------------------------------------- filtr a export
LEVEL_FILTERS = {"all": None, "threats": {"malware"}, "warnings": {"suspicious", "warn"},
                 "info": {"info"}}


def filter_events(events: list[Event], level: str = "all", since: float | None = None,
                  query: str = "") -> list[Event]:
    """Události podle závažnosti (`LEVEL_FILTERS`), období a hledaného textu (bez ohledu na velikost písmen)."""
    levels = LEVEL_FILTERS.get(level)
    q = query.strip().casefold()
    out = []
    for ev in events:
        if levels is not None and ev.level not in levels:
            continue
        if since is not None and ev.time < since:
            continue
        if q and q not in f"{ev.source}\n{ev.obj}\n{ev.action}\n{ev.text}".casefold():
            continue
        out.append(ev)
    return out


LEVEL_LABELS = {"malware": "Hrozba", "suspicious": "Upozornění", "warn": "Upozornění", "info": "Informace"}


def export_csv(events: list[Event], path: str | Path) -> int:
    """Uloží události do CSV (oddělovač středník – Excel v české verzi ho otevře rovnou). Vrací počet."""
    import csv

    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh, delimiter=";")
        w.writerow(["Čas", "Závažnost", "Zdroj", "Objekt", "Akce", "Podrobnosti"])
        for ev in events:
            w.writerow([time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ev.time)),
                        LEVEL_LABELS.get(ev.level, ev.level), ev.source, ev.obj, ev.action, ev.text])
    return len(events)


def daily_counts(events: list[Event], days: int = 30, now: float | None = None) -> list[tuple[str, int, int]]:
    """[(den „d.m.“, hrozby, upozornění)] za posledních `days` dní (nejstarší první) – pro graf v Přehledu."""
    import datetime as dt

    today = dt.date.fromtimestamp(now if now is not None else time.time())
    first = today - dt.timedelta(days=days - 1)
    buckets = {first + dt.timedelta(days=i): [0, 0] for i in range(days)}
    for ev in events:
        day = dt.date.fromtimestamp(ev.time)
        if day in buckets:
            if ev.level == "malware":
                buckets[day][0] += 1
            elif ev.level in ("suspicious", "warn"):
                buckets[day][1] += 1
    return [(f"{d.day}.{d.month}.", t, w) for d, (t, w) in sorted(buckets.items())]


def away_summary(events: list[Event], since: float, limit: int = 3) -> dict | None:
    """Souhrn „Zatímco jste byli pryč“: hrozby a upozornění od `since` (None = nic důležitého).
    {"threats": n, "warnings": n, "latest": [Event, …] (nejnovější první)}"""
    important = [ev for ev in events if ev.time >= since and ev.level in ("malware", "suspicious", "warn")]
    if not important:
        return None
    threats = sum(1 for ev in important if ev.level == "malware")
    important.sort(key=lambda ev: ev.time)
    return {"threats": threats, "warnings": len(important) - threats, "latest": important[::-1][:limit]}
