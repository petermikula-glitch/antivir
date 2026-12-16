"""Drobné nástroje: skartovač souborů, kontrola úniku hesla, plánovač skenů, USB štít."""

from __future__ import annotations

import datetime as dt
import hashlib
import logging
import os
import threading
import urllib.request
import uuid
from typing import Callable

from . import __version__, net
from .config import removable_drives

log = logging.getLogger(__name__)


# ------------------------------------------------------------------ skartovač
def shred_file(path: str, passes: int = 1) -> None:
    """Přepíše obsah souboru náhodnými daty, přejmenuje ho a smaže."""
    size = os.path.getsize(path)
    os.chmod(path, 0o600)
    with open(path, "r+b", buffering=0) as fh:
        for _ in range(max(1, passes)):
            fh.seek(0)
            remaining = size
            while remaining > 0:
                chunk = min(remaining, 1024 * 1024)
                fh.write(os.urandom(chunk))
                remaining -= chunk
            os.fsync(fh.fileno())
        fh.truncate(0)
    new = os.path.join(os.path.dirname(path), uuid.uuid4().hex)
    os.replace(path, new)
    os.remove(new)


def shred_paths(paths: list[str], passes: int = 1,
                progress: Callable[[str], None] | None = None) -> tuple[int, list[str]]:
    done, errors = 0, []
    for target in paths:
        if os.path.isdir(target):
            for root, dirs, files in os.walk(target, topdown=False):
                for name in files:
                    full = os.path.join(root, name)
                    try:
                        if progress:
                            progress(full)
                        shred_file(full, passes)
                        done += 1
                    except OSError as exc:
                        errors.append(f"{full}: {exc.strerror or exc}")
                for name in dirs:
                    try:
                        os.rmdir(os.path.join(root, name))
                    except OSError:
                        pass
            try:
                os.rmdir(target)
            except OSError:
                pass
        else:
            try:
                if progress:
                    progress(target)
                shred_file(target, passes)
                done += 1
            except OSError as exc:
                errors.append(f"{target}: {exc.strerror or exc}")
    log.info("Skartováno souborů: %d, chyb: %d", done, len(errors))
    return done, errors


# --------------------------------------------------------- kontrola hesla
PWNED_URL = "https://api.pwnedpasswords.com/range/"


def _fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": f"Antivir/{__version__}", "Add-Padding": "true"})
    with net.urlopen(req, timeout=20) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def pwned_count(password: str, fetch: Callable[[str], str] = _fetch) -> int:
    """Kolikrát se heslo objevilo v uniklých databázích (služba Have I Been Pwned).

    Heslo se nikam neodesílá: odešle se jen prvních 5 znaků jeho otisku SHA-1
    (tzv. k-anonymita) a porovnání proběhne v počítači.
    """
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    for line in fetch(PWNED_URL + prefix).splitlines():
        hash_suffix, _, count = line.strip().partition(":")
        if hash_suffix.upper() == suffix:
            try:
                return int(count)
            except ValueError:
                return 1
    return 0


# ------------------------------------------------------- plánované skenování
def last_slot(mode: str, day: int, hhmm: str, now: dt.datetime) -> dt.datetime | None:
    """Poslední plánovaný termín, který už nastal (nebo None, pokud plán vypnutý)."""
    if mode not in ("daily", "weekly"):
        return None
    try:
        hour, minute = (int(x) for x in hhmm.split(":", 1))
    except ValueError:
        hour, minute = 12, 0
    slot = now.replace(hour=hour % 24, minute=minute % 60, second=0, microsecond=0)
    if mode == "daily":
        if slot > now:
            slot -= dt.timedelta(days=1)
    else:
        slot -= dt.timedelta(days=(slot.weekday() - day) % 7)
        if slot > now:
            slot -= dt.timedelta(days=7)
    return slot


def scheduled_scan_due(mode: str, day: int, hhmm: str, last_run: float | None,
                       now: dt.datetime | None = None) -> bool:
    now = now or dt.datetime.now()
    slot = last_slot(mode, day, hhmm, now)
    if slot is None:
        return False
    if last_run is None:
        return True
    return dt.datetime.fromtimestamp(last_run) < slot


# --------------------------------------------------------------- USB štít
class UsbGuard:
    """Hlídá připojení nových vyměnitelných disků."""

    def __init__(self, on_new_drive: Callable[[str], None], interval: float = 3.0,
                 lister: Callable[[], list[str]] = removable_drives):
        self.on_new_drive = on_new_drive
        self.interval = interval
        self.lister = lister
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._known: set[str] = set()

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.running:
            return
        self._known = set(self.lister())  # už připojené disky neskenujeme
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="usbguard", daemon=True)
        self._thread.start()
        log.info("USB štít zapnut")

    def stop(self) -> None:
        if self.running:
            self._stop.set()
            self._thread.join(timeout=5)
            self._thread = None
            log.info("USB štít vypnut")

    def poll(self) -> list[str]:
        current = set(self.lister())
        new = sorted(current - self._known)
        self._known = current
        for drive in new:
            log.info("Připojen nový disk: %s", drive)
            try:
                self.on_new_drive(drive)
            except Exception:
                log.exception("Chyba při obsluze nového disku")
        return new

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                self.poll()
            except Exception:  # např. chyba při zjišťování disků – štít musí běžet dál
                log.exception("USB štít: chyba kontroly disků")
