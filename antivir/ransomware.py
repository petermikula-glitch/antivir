"""Ochrana proti ransomwaru.

Dvě metody detekce:
  1. Návnadové soubory – skryté soubory v chráněných složkách. Běžný program na ně
     nesáhne; pokud se změní nebo zmizí, s velkou pravděpodobností jde o šifrování.
  2. Detekce hromadných změn – mnoho přejmenování na neznámé přípony, zápis
     zašifrovaných (vysoce náhodných) dat do textových souborů nebo vytváření
     „výkupných“ poznámek během krátké doby.

Při poplachu se najde proces, který nejvíc zapisuje na disk, a pozastaví se
(zmrazí). Uživatel pak rozhodne, zda ho ukončit, nebo mu důvěřovat.
"""

from __future__ import annotations

import hashlib
import logging
import math
import os
import re
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import PurePath
from typing import Callable

from .config import IS_WINDOWS, Settings

log = logging.getLogger(__name__)

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
except Exception:  # pragma: no cover
    FileSystemEventHandler = object  # type: ignore
    Observer = None  # type: ignore

CANARY_NAMES = ("!~antivir-kontrola.docx", "~~antivir-kontrola.xlsx")
CANARY_CONTENT = (
    b"Tento soubor vytvoril program Antivir jako navnadu pro ransomware.\r\n"
    b"Prosim nemazte ho a neupravujte. Je skryty a nezabira misto.\r\n" * 40
)

# Typy souborů, které běžně obsahují čitelná (nízkoentropická) data.
LOW_ENTROPY_EXT = {
    ".txt", ".csv", ".doc", ".xls", ".ppt", ".rtf", ".bmp", ".wav",
    ".sql", ".xml", ".json", ".html", ".htm", ".md", ".log", ".ini", ".svg",
    ".dxf", ".eml", ".vcf", ".tex", ".py", ".js", ".css", ".c", ".cpp", ".java",
}
# Pozor: TIFF, PSD a DWG sem nepatří – bývají komprimované (sken do TIFF s JPEG, výkresy AutoCADu)
# a jejich vysoká entropie by při kopírování složky vyvolala planý poplach.

# Přípony, na které se dokumenty běžně přejmenovávají (nejde o šifrování).
KNOWN_EXT = LOW_ENTROPY_EXT | {
    ".docx", ".xlsx", ".pptx", ".pdf", ".odt", ".ods", ".odp", ".jpg", ".jpeg", ".png",
    ".gif", ".heic", ".webp", ".raw", ".cr2", ".nef", ".mp3", ".mp4", ".mov", ".avi",
    ".mkv", ".flac", ".tif", ".tiff", ".psd", ".dwg", ".zip", ".rar", ".7z", ".tmp", ".bak", ".old", ".part", ".crdownload",
    ".lnk", ".url", ".ini", ".db", ".exe", ".msi", ".iso", ".pst", ".ost", ".one", ".m4a",
    ".wma", ".wmv", ".epub", ".mobi", ".odg", ".xlsm", ".docm", ".pptm", "",
}
RANSOM_NOTE_RE = re.compile(
    r"(readme|read_me|how_to|how-to|howto|decrypt|restore|recover|ransom|instruction|_help_|help_decrypt|unlock)",
    re.I,
)
CRITICAL_PROCESSES = {
    "system", "system idle process", "registry", "smss.exe", "csrss.exe", "wininit.exe",
    "services.exe", "lsass.exe", "winlogon.exe", "svchost.exe", "explorer.exe", "dwm.exe",
    "msmpeng.exe", "searchindexer.exe", "memory compression", "fontdrvhost.exe",
}


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def is_suspicious_rename(src: str, dest: str) -> bool:
    """Přejmenování typické pro ransomware: dokument.docx -> dokument.docx.locked / .xyz12"""
    s_ext = PurePath(src).suffix.lower()
    d_ext = PurePath(dest).suffix.lower()
    if s_ext == d_ext or d_ext in KNOWN_EXT:
        return False
    return s_ext in KNOWN_EXT


def is_encrypted_copy_name(path: str) -> bool:
    """Nový soubor typu „smlouva.docx.locked“ – zašifrovaná kopie dokumentu."""
    suffixes = [x.lower() for x in PurePath(path).suffixes]
    if len(suffixes) < 2:
        return False
    return suffixes[-2] in KNOWN_EXT and suffixes[-2] != "" and suffixes[-1] not in KNOWN_EXT


def is_ransom_note(path: str) -> bool:
    p = PurePath(path)
    return p.suffix.lower() in (".txt", ".html", ".htm", ".hta", ".url") and bool(RANSOM_NOTE_RE.search(p.stem))


class RansomwareDetector:
    """Čistá logika detekce – počítá podezřelé události v časovém okně."""

    def __init__(self, threshold: int = 10, window: float = 20.0, note_threshold: int = 3):
        self.threshold = threshold
        self.window = window
        self.note_threshold = note_threshold
        self._events: deque[tuple[float, str, str]] = deque()

    def record(self, kind: str, path: str, now: float | None = None) -> str | None:
        """Zaznamená událost; vrací důvod poplachu, nebo None."""
        now = time.monotonic() if now is None else now
        if kind == "canary":
            return f"byl změněn návnadový soubor ({path})"
        self._events.append((now, kind, path))
        while self._events and now - self._events[0][0] > self.window:
            self._events.popleft()
        kinds = Counter(k for _, k, _ in self._events)
        folders = {os.path.dirname(p) for _, k, p in self._events if k == "note"}
        if kinds["note"] >= self.note_threshold and len(folders) >= 2:
            return f"v {len(folders)} složkách se objevily poznámky s požadavkem výkupného"
        suspicious = kinds["rename"] + kinds["encrypt"]
        if suspicious >= self.threshold:
            return (f"během {int(self.window)} s bylo podezřele změněno {suspicious} souborů "
                    f"(přejmenování: {kinds['rename']}, zašifrování: {kinds['encrypt']})")
        return None

    def reset(self) -> None:
        self._events.clear()

    def samples(self, n: int = 5) -> list[str]:
        return [p for _, _, p in list(self._events)[-n:]]


@dataclass
class Culprit:
    pid: int
    name: str
    exe: str
    written_mb: float
    suspended: bool = False


@dataclass
class RansomwareAlert:
    reason: str
    culprits: list[Culprit] = field(default_factory=list)
    samples: list[str] = field(default_factory=list)


def _is_protected_process(proc_name: str, exe: str, trusted: list[str]) -> bool:
    if proc_name.lower() in CRITICAL_PROCESSES:
        return True
    norm = os.path.normcase(exe or "")
    if not norm:
        return True
    if any(norm == os.path.normcase(t) for t in trusted):
        return True
    if IS_WINDOWS:
        windir = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows"))
        defender = os.path.normcase(os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"),
                                                 "Microsoft", "Windows Defender"))
        if norm.startswith(windir + os.sep) or norm.startswith(defender + os.sep):
            return True
    return False


def find_culprits(trusted: list[str], sample_seconds: float = 1.5, limit: int = 3) -> list[Culprit]:
    """Najde procesy, které právě nejvíc zapisují na disk."""
    if psutil is None:
        return []
    own = os.getpid()
    before: dict[int, int] = {}
    for p in psutil.process_iter(["pid"]):
        try:
            before[p.pid] = p.io_counters().write_bytes
        except (psutil.Error, AttributeError, OSError):
            continue
    time.sleep(sample_seconds)
    candidates = []
    for pid, start in before.items():
        if pid == own or pid <= 4:
            continue
        try:
            p = psutil.Process(pid)
            delta = p.io_counters().write_bytes - start
            if delta < 256 * 1024:
                continue
            name, exe = p.name(), p.exe()
        except (psutil.Error, OSError):
            continue
        if _is_protected_process(name, exe, trusted):
            continue
        candidates.append(Culprit(pid, name, exe, delta / 1024 / 1024))
    candidates.sort(key=lambda c: c.written_mb, reverse=True)
    return candidates[:limit]


def suspend(pid: int) -> bool:
    try:
        psutil.Process(pid).suspend()
        return True
    except Exception:
        return False


def resume(pid: int) -> bool:
    try:
        psutil.Process(pid).resume()
        return True
    except Exception:
        return False


def kill(pid: int, wait: float = 3.0) -> bool:
    """Ukončí proces a krátce počká, než skončí – jinak by jeho soubor byl ještě zamčený
    a nešel by hned přesunout do karantény."""
    try:
        proc = psutil.Process(pid)
        proc.kill()
    except Exception:
        return False
    try:
        proc.wait(timeout=wait)
    except Exception:
        pass
    return True


class _Handler(FileSystemEventHandler):
    def __init__(self, guard: "RansomwareGuard"):
        super().__init__()
        self.guard = guard

    def on_moved(self, event):
        if not event.is_directory:
            self.guard.handle("moved", event.src_path, event.dest_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.guard.handle("modified", event.src_path)

    def on_created(self, event):
        if not event.is_directory:
            self.guard.handle("created", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self.guard.handle("deleted", event.src_path)


class RansomwareGuard:
    def __init__(self, settings: Settings, on_alert: Callable[[RansomwareAlert], None] | None = None):
        self.settings = settings
        self.on_alert = on_alert
        self.detector = RansomwareDetector()
        self._observer = None
        self._lock = threading.Lock()
        self._canaries: dict[str, str] = {}  # normcase cesta -> sha256
        self._last_alert = 0.0
        self._alert_cooldown = 60.0
        self.folders: list[str] = []
        self.culprit_finder: Callable[[list[str]], list[Culprit]] = find_culprits
        # Řízený přístup ke složkám (Defender) zakazuje neznámým programům měnit chráněné složky a každý
        # pokus oznámí. Dokud Antivir není mezi povolenými, návnady nevytváří ani nemaže, jen hlídá ty,
        # které už existují.
        self.cfa_check: Callable[[], bool] = _cfa_blocks_us
        self.cfa_blocked = False

    @property
    def available(self) -> bool:
        return Observer is not None

    @property
    def running(self) -> bool:
        return self._observer is not None and self._observer.is_alive()

    # ------------------------------------------------------------ návnady
    def deploy_canaries(self, folders: list[str]) -> int:
        count = 0
        digest = hashlib.sha256(CANARY_CONTENT).hexdigest()
        self.cfa_blocked = self._cfa_blocked()
        for folder in folders:
            for name in CANARY_NAMES:
                path = os.path.join(folder, name)
                try:
                    exists = os.path.exists(path)
                    intact = exists and _read(path) == CANARY_CONTENT
                    if self.cfa_blocked:
                        if intact:  # existující návnadu hlídat lze i bez zápisu
                            self._canaries[os.path.normcase(path)] = digest
                            count += 1
                        continue
                    if not intact:
                        if IS_WINDOWS and exists:
                            _set_attrs(path, 0x80)  # odebrat skrytí, aby šlo přepsat
                        try:
                            with open(path, "wb") as fh:
                                fh.write(CANARY_CONTENT)
                        except PermissionError:
                            if IS_WINDOWS:
                                # Nejspíš řízený přístup ke složkám: další pokusy by Defender jen znovu
                                # oznamoval – zapamatovat a přestat.
                                from . import defender

                                defender.remember_cfa_mode(defender.CFA_BLOCK)
                                self.cfa_blocked = True
                            raise
                    if IS_WINDOWS and (_get_attrs(path) & 0x6) != 0x6:
                        _set_attrs(path, 0x2 | 0x4)  # skrytý + systémový (jen když ještě není)
                    self._canaries[os.path.normcase(path)] = digest
                    count += 1
                except OSError as exc:
                    log.debug("Návnadu %s nelze vytvořit: %s", path, exc)
                if self.cfa_blocked and IS_WINDOWS:
                    break
        if self.cfa_blocked:
            log.info("Řízený přístup ke složkám nedovoluje Antiviru měnit chráněné složky – nové návnady se "
                     "nevytvářejí (hlídá se %d existujících)", count)
        return count

    def _cfa_blocked(self) -> bool:
        try:
            return bool(self.cfa_check())
        except Exception as exc:
            log.debug("Stav řízeného přístupu ke složkám: %s", exc)
            return False

    def remove_canaries(self, folders: list[str]) -> None:
        self._canaries.clear()
        if self._cfa_blocked():
            return  # mazání by Defender zablokoval a oznámil
        for folder in folders:
            for name in CANARY_NAMES:
                path = os.path.join(folder, name)
                if not os.path.exists(path):
                    continue
                try:
                    if IS_WINDOWS:
                        _set_attrs(path, 0x80)
                    os.remove(path)
                except OSError:
                    pass

    def _canary_tampered(self, path: str) -> bool:
        key = os.path.normcase(path)
        expected = self._canaries.get(key)
        if expected is None:
            return False
        try:
            with open(path, "rb") as fh:
                return hashlib.sha256(fh.read()).hexdigest() != expected
        except FileNotFoundError:
            return True
        except OSError:
            return False  # soubor je jen dočasně zamčený

    # ------------------------------------------------------------- události
    def handle(self, kind: str, path: str, dest: str | None = None) -> None:
        reason = None
        if kind in ("moved", "deleted") and os.path.normcase(path) in self._canaries:
            reason = self.detector.record("canary", path)
        elif kind in ("modified", "created") and self._canary_tampered(path):
            reason = self.detector.record("canary", path)
        elif kind == "moved" and dest and is_suspicious_rename(path, dest):
            reason = self.detector.record("rename", dest)
        elif kind == "created" and is_encrypted_copy_name(path):
            reason = self.detector.record("rename", path)
        elif kind == "created" and is_ransom_note(path):
            reason = self.detector.record("note", path)
        elif kind in ("modified", "created") and PurePath(path).suffix.lower() in LOW_ENTROPY_EXT:
            try:
                with open(path, "rb") as fh:
                    data = fh.read(65536)
            except OSError:
                data = b""
            if len(data) >= 1024 and entropy(data) > 7.5:
                reason = self.detector.record("encrypt", path)
        if reason:
            self._raise_alert(reason)

    def _raise_alert(self, reason: str) -> None:
        with self._lock:
            now = time.monotonic()
            if now - self._last_alert < self._alert_cooldown:
                return
            self._last_alert = now
        samples = self.detector.samples()
        self.detector.reset()
        log.warning("RANSOMWARE: %s", reason)
        threading.Thread(target=self._respond, args=(reason, samples), daemon=True).start()

    def _respond(self, reason: str, samples: list[str]) -> None:
        trusted = list(self.settings.get("ransomware_trusted") or [])
        culprits = self.culprit_finder(trusted)
        for c in culprits:
            c.suspended = suspend(c.pid)
            log.warning("Pozastaven proces %s (PID %d, %s)", c.name, c.pid, c.exe)
        alert = RansomwareAlert(reason, culprits, samples)
        if self.on_alert:
            try:
                self.on_alert(alert)
            except Exception:
                log.exception("Chyba v obsluze poplachu")

    # ------------------------------------------------------------- start/stop
    def start(self, folders: list[str] | None = None) -> list[str]:
        self.stop()
        if Observer is None:
            raise RuntimeError("balíček watchdog není nainstalován")
        folders = folders if folders is not None else self.settings.get("ransomware_folders")
        folders = [f for f in folders if os.path.isdir(f)]
        if self.settings.get("ransomware_canaries"):
            self.deploy_canaries(folders)
        observer = Observer()
        handler = _Handler(self)
        watched = []
        for f in folders:
            try:
                observer.schedule(handler, f, recursive=True)
                watched.append(f)
            except OSError as exc:
                log.warning("Složku %s nelze chránit: %s", f, exc)
        observer.daemon = True
        observer.start()
        self._observer = observer
        self.folders = watched
        log.info("Ochrana proti ransomwaru zapnuta (%d složek)", len(watched))
        return watched

    def stop(self) -> None:
        if self._observer is None:
            return
        try:
            self._observer.stop()
            self._observer.join(timeout=5)
        except Exception:
            pass
        self._observer = None
        self.folders = []
        log.info("Ochrana proti ransomwaru vypnuta")


def _read(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def _cfa_blocks_us() -> bool:
    from . import defender

    return defender.cfa_blocks(defender.app_exe())


def _get_attrs(path: str) -> int:
    import ctypes

    attrs = ctypes.windll.kernel32.GetFileAttributesW(str(path))
    return 0 if attrs == 0xFFFFFFFF else attrs


def _set_attrs(path: str, attrs: int) -> None:
    import ctypes

    ctypes.windll.kernel32.SetFileAttributesW(str(path), attrs)
