"""Ochrana v reálném čase: sleduje složky a kontroluje nové / změněné soubory."""

from __future__ import annotations

import logging
import os
import threading
import time
from dataclasses import dataclass
from typing import Callable

from .config import Settings
from .quarantine import Quarantine
from .scanner import Scanner, ScanResult

log = logging.getLogger(__name__)

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
except Exception:  # pragma: no cover
    FileSystemEventHandler = object  # type: ignore
    Observer = None  # type: ignore

# Rozpracovaná stahování – zkontrolují se až po přejmenování na finální název.
PARTIAL_EXT = (".crdownload", ".part", ".partial", ".download", ".tmp", ".opdownload")
SETTLE_SECONDS = 1.5


@dataclass
class RealtimeEvent:
    result: ScanResult
    action: str  # "quarantined", "detected", "quarantine_failed"


class _Handler(FileSystemEventHandler):
    def __init__(self, owner: "RealtimeProtector"):
        super().__init__()
        self.owner = owner

    def on_created(self, event):
        if not event.is_directory:
            self.owner.enqueue(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.owner.enqueue(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.owner.enqueue(event.dest_path)


class RealtimeProtector:
    def __init__(
        self,
        scanner: Scanner,
        quarantine: Quarantine,
        settings: Settings,
        on_event: Callable[[RealtimeEvent], None] | None = None,
    ):
        self.scanner = scanner
        self.quarantine = quarantine
        self.settings = settings
        self.on_event = on_event
        self._observer = None
        self._pending: dict[str, float] = {}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._worker: threading.Thread | None = None
        self.watched: list[str] = []

    @property
    def available(self) -> bool:
        return Observer is not None

    @property
    def running(self) -> bool:
        return self._observer is not None

    def start(self, folders: list[str] | None = None) -> list[str]:
        """Spustí sledování; vrací seznam skutečně sledovaných složek."""
        self.stop()
        if Observer is None:
            raise RuntimeError("balíček watchdog není nainstalován")
        folders = folders if folders is not None else self.settings.get("watch_folders")
        observer = Observer()
        handler = _Handler(self)
        watched = []
        for folder in folders:
            if os.path.isdir(folder):
                try:
                    observer.schedule(handler, folder, recursive=True)
                    watched.append(folder)
                except OSError as exc:
                    log.warning("Složku %s nelze sledovat: %s", folder, exc)
        observer.daemon = True
        observer.start()
        self._observer = observer
        self.watched = watched
        self._stop.clear()
        self._worker = threading.Thread(target=self._run, name="realtime-worker", daemon=True)
        self._worker.start()
        log.info("Ochrana v reálném čase zapnuta (%d složek)", len(watched))
        return watched

    def stop(self) -> None:
        if self._observer is None:
            return
        self._stop.set()
        try:
            self._observer.stop()
            self._observer.join(timeout=5)
        except Exception:
            pass
        self._observer = None
        self.watched = []
        with self._lock:
            self._pending.clear()
        log.info("Ochrana v reálném čase vypnuta")

    def enqueue(self, path: str) -> None:
        if path.lower().endswith(PARTIAL_EXT):
            return
        with self._lock:
            self._pending[path] = time.monotonic()

    def _run(self) -> None:
        sizes: dict[str, int] = {}
        while not self._stop.wait(0.5):
            now = time.monotonic()
            ready = []
            with self._lock:
                for path, seen in list(self._pending.items()):
                    if now - seen >= SETTLE_SECONDS:
                        ready.append(path)
                        del self._pending[path]
            for path in ready:
                try:
                    size = os.path.getsize(path)
                except OSError:
                    sizes.pop(path, None)
                    continue
                # Soubor se ještě zapisuje – zkusit znovu později.
                if sizes.get(path) != size:
                    sizes[path] = size
                    with self._lock:
                        self._pending[path] = now
                    continue
                sizes.pop(path, None)
                self._check(path)

    def check_now(self, path: str) -> RealtimeEvent | None:
        """Okamžitá kontrola souboru (používá se i v testech)."""
        return self._check(path)

    def _check(self, path: str) -> RealtimeEvent | None:
        result = self.scanner.scan_file(path, use_defender=bool(self.settings.get("defender_realtime")))
        if not result.is_threat:
            return None
        action = "detected"
        if result.verdict == "malware" and self.settings.get("auto_quarantine"):
            try:
                self.quarantine.add(path, result.description, result.sha256)
                action = "quarantined"
            except OSError as exc:
                log.error("Karanténa selhala pro %s: %s", path, exc)
                action = "quarantine_failed"
        log.warning("Reálný čas: %s – %s (%s)", path, result.description, action)
        event = RealtimeEvent(result, action)
        if self.on_event:
            try:
                self.on_event(event)
            except Exception:
                log.exception("Chyba v obsluze události")
        return event
