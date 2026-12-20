"""Ochrana v reálném čase: sleduje složky a kontroluje nové / změněné soubory."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from dataclasses import dataclass
from typing import Callable

from . import motw
from .config import IS_WINDOWS, Settings, data_dir, quarantine_dir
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


DOWNLOAD_SEEN_FILE = "downloads-seen.json"
DOWNLOAD_REPEAT = 30 * 86400  # stejný stažený soubor znovu ohlásit nejdřív po 30 dnech
DOWNLOAD_SEEN_MAX = 4000


@dataclass
class RealtimeEvent:
    result: ScanResult
    action: str  # "quarantined", "detected", "quarantine_failed", "downloaded" (čistý program z internetu)
    origin: motw.MotW | None = None


def attachment_folders() -> list[str]:
    """Složky, kam Outlook ukládá otevřené přílohy e-mailů."""
    if not IS_WINDOWS:
        return []
    local = os.environ.get("LOCALAPPDATA", "")
    if not local:
        return []
    candidates = [
        os.path.join(local, "Microsoft", "Windows", "INetCache", "Content.Outlook"),   # klasický Outlook
        os.path.join(local, "Microsoft", "Olk", "Attachments"),                         # nový Outlook
        os.path.join(local, "Packages", "microsoft.windowscommunicationsapps_8wekyb3d8bbwe",
                     "LocalState", "Files"),                                            # Pošta Windows
    ]
    return [c for c in candidates if os.path.isdir(c)]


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
        self._downloads_seen: dict[str, float] | None = None  # načte se při prvním staženém souboru

    @property
    def available(self) -> bool:
        return Observer is not None

    @property
    def running(self) -> bool:
        """Sledování běží – pozorovatel složek i vlákno, které soubory kontroluje (spadlé vlákno
        znamená vypnutou ochranu, i když pozorovatel ještě žije – samooprava štít pak spustí znovu)."""
        obs, worker = self._observer, self._worker
        return obs is not None and obs.is_alive() and worker is not None and worker.is_alive()

    def start(self, folders: list[str] | None = None) -> list[str]:
        """Spustí sledování; vrací seznam skutečně sledovaných složek."""
        self.stop()
        if Observer is None:
            raise RuntimeError("balíček watchdog není nainstalován")
        if folders is None:
            folders = list(self.settings.get("watch_folders"))
            if self.settings.get("watch_email_attachments"):
                low = {f.lower() for f in folders}
                folders += [f for f in attachment_folders() if f.lower() not in low]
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

    def excluded(self, path: str) -> bool:
        """Soubor je ve výjimkách z Nastavení (nebo v karanténě) – ochrana v reálném čase ho nekontroluje."""
        exclusions = list(self.settings.get("exclusions") or []) + [str(quarantine_dir())]
        return self.scanner._excluded(path, exclusions)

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
                try:
                    self._check(path)
                except Exception:  # chyba jednoho souboru nesmí vypnout celou ochranu
                    log.exception("Ochrana v reálném čase: kontrola %s selhala", path)

    def check_now(self, path: str) -> RealtimeEvent | None:
        """Okamžitá kontrola souboru (používá se i v testech)."""
        return self._check(path)

    def _check(self, path: str) -> RealtimeEvent | None:
        if self.excluded(path):
            return None
        origin = motw.read(path) if self.settings.get("motw_check") and motw.is_risky(path) else None
        downloaded = origin is not None and origin.from_internet
        # Programy z internetu vždy ověří i Defender, i když je to pro ostatní soubory vypnuté.
        result = self.scanner.scan_file(
            path, use_defender=bool(self.settings.get("defender_realtime")) or downloaded)
        if not result.is_threat:
            if downloaded and result.sha256 and self._first_download(result.sha256):
                event = RealtimeEvent(result, "downloaded", origin)
                log.info("Stažený soubor z %s: %s – bez nálezu", origin.source, path)
                self._emit(event)
                return event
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
        event = RealtimeEvent(result, action, origin)
        self._emit(event)
        return event

    def _first_download(self, sha256: str) -> bool:
        """Každý stažený soubor hlásit jen jednou – i po restartu Antiviru (seznam se ukládá).

        Zápis vyvolá více událostí a staré soubory ve Stažených se znovu kontrolují, kdykoli je
        jiný program jen přečte nebo změní jejich atributy."""
        now = time.time()
        with self._lock:
            seen = self._load_downloads_seen()
            if now - seen.get(sha256, -1e12) < DOWNLOAD_REPEAT:
                return False
            seen[sha256] = now
            if len(seen) > DOWNLOAD_SEEN_MAX:
                keep = sorted(seen.items(), key=lambda kv: kv[1])[-DOWNLOAD_SEEN_MAX // 2:]
                self._downloads_seen = seen = dict(keep)
            self._save_downloads_seen(seen)
            return True

    def _downloads_seen_path(self):
        return data_dir() / DOWNLOAD_SEEN_FILE

    def _load_downloads_seen(self) -> dict[str, float]:
        if self._downloads_seen is None:
            try:
                data = json.loads(self._downloads_seen_path().read_text(encoding="utf-8"))
                self._downloads_seen = {str(k): float(v) for k, v in data.items()} if isinstance(data, dict) else {}
            except (OSError, ValueError, TypeError, AttributeError):
                self._downloads_seen = {}
        return self._downloads_seen

    def _save_downloads_seen(self, seen: dict[str, float]) -> None:
        path = self._downloads_seen_path()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(seen), encoding="utf-8")
            os.replace(tmp, path)
        except OSError as exc:
            log.debug("Seznam ohlášených stažených souborů nelze uložit: %s", exc)

    def _emit(self, event: RealtimeEvent) -> None:
        if self.on_event:
            try:
                self.on_event(event)
            except Exception:
                log.exception("Chyba v obsluze události")
