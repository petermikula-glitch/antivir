"""Ochrana kamery a mikrofonu.

Windows si u každé aplikace zapisuje, kdy začala a přestala používat kameru nebo
mikrofon (registr CapabilityAccessManager\\ConsentStore). Hodnota
LastUsedTimeStop = 0 znamená, že aplikace zařízení právě používá. Antivir to
každé dvě sekundy kontroluje a upozorní na každou aplikaci, která kameru nebo
mikrofon zapne – u neznámých programů nabídne jejich ukončení.
"""

from __future__ import annotations

import logging
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable

from .config import IS_WINDOWS

log = logging.getLogger(__name__)

CONSENT = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
DEVICES = {"webcam": "kamera", "microphone": "mikrofon"}
DEVICES_ACC = {"webcam": "kameru", "microphone": "mikrofon"}  # 4. pád do vět („zapnula kameru“)
# Běžné aplikace pro videohovory – upozornění na ně jen v historii, bez vyskakovacího okna.
KNOWN_APPS = ("teams", "zoom", "skype", "discord", "webex", "slack", "whatsapp", "signal", "telegram", "obs",
              "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe",
              "microsoft.windowscamera", "microsoft.windowssoundrecorder", "camerahub", "nvidia broadcast",
              "facetime", "messenger", "google meet")


@dataclass
class DeviceUse:
    device: str  # webcam / microphone
    app: str  # cesta k programu nebo název balíčku
    packaged: bool
    start: datetime | None
    stop: datetime | None
    allowed: str = ""

    @property
    def active(self) -> bool:
        return self.start is not None and self.stop is None

    @property
    def name(self) -> str:
        if self.packaged:
            return self.app.split("_")[0]
        return os.path.basename(self.app.replace("#", "\\").replace("\\", os.sep)) or self.app

    @property
    def path(self) -> str:
        return self.app.replace("#", "\\") if not self.packaged else ""

    @property
    def known(self) -> bool:
        low = self.app.lower()
        return any(k in low for k in KNOWN_APPS)


def filetime(value) -> datetime | None:
    try:
        value = int(value)
    except (TypeError, ValueError):
        return None
    if value <= 0:
        return None
    return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value // 10)


def parse_entry(device: str, app: str, packaged: bool, values: dict) -> DeviceUse:
    return DeviceUse(device, app, packaged, filetime(values.get("LastUsedTimeStart")),
                     filetime(values.get("LastUsedTimeStop")), str(values.get("Value") or ""))


def _values(key) -> dict:
    import winreg

    out, i = {}, 0
    while True:
        try:
            name, value, _ = winreg.EnumValue(key, i)
        except OSError:
            return out
        out[name] = value
        i += 1


def _subkeys(key) -> list[str]:
    import winreg

    out, i = [], 0
    while True:
        try:
            out.append(winreg.EnumKey(key, i))
        except OSError:
            return out
        i += 1


def read_usage() -> list[DeviceUse]:
    if not IS_WINDOWS:
        return []
    import winreg

    uses = []
    for device in DEVICES:
        try:
            root = winreg.OpenKey(winreg.HKEY_CURRENT_USER, f"{CONSENT}\\{device}")
        except OSError:
            continue
        with root:
            for sub in _subkeys(root):
                try:
                    with winreg.OpenKey(root, sub) as k:
                        if sub == "NonPackaged":
                            for app in _subkeys(k):
                                with winreg.OpenKey(k, app) as ak:
                                    uses.append(parse_entry(device, app, False, _values(ak)))
                        else:
                            uses.append(parse_entry(device, sub, True, _values(k)))
                except OSError:
                    continue
    return uses


def get_blocked(device: str) -> bool:
    if not IS_WINDOWS:
        return False
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, f"{CONSENT}\\{device}") as k:
            return str(winreg.QueryValueEx(k, "Value")[0]).lower() == "deny"
    except OSError:
        return False


def set_blocked(device: str, blocked: bool) -> None:
    """Zakáže/povolí zařízení všem aplikacím aktuálního uživatele (jako přepínač v Nastavení Windows)."""
    if not IS_WINDOWS:
        return
    import winreg

    value = "Deny" if blocked else "Allow"
    for path in (f"{CONSENT}\\{device}", f"{CONSENT}\\{device}\\NonPackaged"):
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, path) as k:
            winreg.SetValueEx(k, "Value", 0, winreg.REG_SZ, value)
    log.info("%s: %s", DEVICES[device], "zakázáno" if blocked else "povoleno")


class DeviceGuard:
    """Hlídá zapnutí kamery a mikrofonu; on_start(DeviceUse) se zavolá při každém novém použití."""

    def __init__(self, on_start: Callable[[DeviceUse], None] | None = None, interval: float = 2.0,
                 reader: Callable[[], list[DeviceUse]] = read_usage):
        self.on_start = on_start
        self.interval = interval
        self.reader = reader
        self._active: set[tuple[str, str]] = set()
        self._idle = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.running or not IS_WINDOWS:
            return
        self._stop.clear()
        # co už běží při spuštění, nehlásíme
        self._active = {(u.device, u.app) for u in self.reader() if u.active}
        self._thread = threading.Thread(target=self._loop, name="device-guard", daemon=True)
        self._thread.start()
        log.info("Ochrana kamery a mikrofonu spuštěna")

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3)
        self._thread = None

    def _loop(self) -> None:
        watcher = None
        if self.reader is read_usage:
            try:
                from .winutil import RegistryWatcher

                watcher = RegistryWatcher([f"{CONSENT}\\{d}" for d in DEVICES])
                log.info("Ochrana kamery a mikrofonu: čeká na události Windows (bez dotazování)")
            except Exception as exc:
                log.info("Ochrana kamery a mikrofonu: oznámení o změnách nejsou k dispozici (%s), "
                         "kontroluji každé %g s", exc, self.interval)
        try:
            while not self._stop.is_set():
                if watcher is not None:
                    try:
                        # Změna v registru = zapnutí/vypnutí zařízení. Pojistně kontrolujeme i jednou za minutu.
                        changed = watcher.wait(1.0)
                    except OSError as exc:  # pragma: no cover - jen Windows
                        log.debug("Ochrana kamery: %s – přecházím na dotazování", exc)
                        watcher.close()
                        watcher = None
                        continue
                    self._idle = 0 if changed else self._idle + 1
                    if not changed and self._idle % 60:
                        continue
                elif self._stop.wait(self.interval):
                    break
                try:
                    self.poll()
                except Exception as exc:  # pragma: no cover
                    log.debug("Ochrana kamery: %s", exc)
        finally:
            if watcher is not None:
                watcher.close()

    def poll(self) -> list[DeviceUse]:
        uses = [u for u in self.reader() if u.active]
        now = {(u.device, u.app) for u in uses}
        new = [u for u in uses if (u.device, u.app) not in self._active]
        self._active = now
        for u in new:
            if self.on_start:
                self.on_start(u)
        return new
