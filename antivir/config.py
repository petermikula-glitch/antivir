"""Cesty k datům a uživatelské nastavení."""

from __future__ import annotations

import json
import os
import string
import sys
import threading
from pathlib import Path

from . import APP_NAME

IS_WINDOWS = sys.platform == "win32"


def data_dir() -> Path:
    """Složka s databází, karanténou, logem a nastavením."""
    override = os.environ.get("ANTIVIR_HOME")
    if override:
        path = Path(override)
    elif IS_WINDOWS:
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        path = Path(base) / APP_NAME
    else:
        base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
        path = Path(base) / "antivir"
    path.mkdir(parents=True, exist_ok=True)
    return path


def resource_dir() -> Path:
    """Složka se soubory dodanými s programem (výchozí YARA pravidla)."""
    return Path(__file__).resolve().parent


def user_rules_dir() -> Path:
    path = data_dir() / "rules"
    path.mkdir(parents=True, exist_ok=True)
    return path


def quarantine_dir() -> Path:
    path = data_dir() / "quarantine"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _known_folder(name: str) -> Path:
    return Path.home() / name


def startup_folders() -> list[Path]:
    """Složky Po spuštění (programy spouštěné při přihlášení)."""
    if not IS_WINDOWS:
        return []
    result = []
    appdata = os.environ.get("APPDATA")
    if appdata:
        result.append(Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")
    programdata = os.environ.get("PROGRAMDATA")
    if programdata:
        result.append(Path(programdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "StartUp")
    return result


def default_watch_folders() -> list[str]:
    folders = [_known_folder("Downloads"), _known_folder("Desktop")]
    folders += startup_folders()
    return [str(p) for p in folders if p.is_dir()]


def quick_scan_targets() -> list[str]:
    folders = [_known_folder("Downloads"), _known_folder("Desktop"), _known_folder("Documents")]
    folders += startup_folders()
    temp = os.environ.get("TEMP") or os.environ.get("TMP")
    if temp:
        folders.append(Path(temp))
    if IS_WINDOWS:
        appdata = os.environ.get("APPDATA")
        if appdata:
            # Častá místa, kam se malware ukládá.
            folders.append(Path(appdata) / "Microsoft" / "Windows" / "Start Menu")
        public = os.environ.get("PUBLIC")
        if public:
            folders.append(Path(public))
    seen, result = set(), []
    for p in folders:
        key = str(p).lower()
        if p.is_dir() and key not in seen:
            seen.add(key)
            result.append(str(p))
    return result


def full_scan_targets() -> list[str]:
    """Všechny pevné disky (Windows) nebo domovská složka (jinde)."""
    if not IS_WINDOWS:
        return [str(Path.home())]
    import ctypes

    drives = []
    bitmask = ctypes.windll.kernel32.GetLogicalDrives()
    for i, letter in enumerate(string.ascii_uppercase):
        if bitmask & (1 << i):
            root = f"{letter}:\\"
            # 3 = DRIVE_FIXED
            if ctypes.windll.kernel32.GetDriveTypeW(root) == 3:
                drives.append(root)
    return drives


DEFAULTS: dict = {
    "realtime_enabled": True,
    "watch_folders": None,  # None = výchozí složky
    "use_heuristics": True,
    "use_yara": True,
    "defender_realtime": True,
    "defender_on_scan": False,
    "auto_quarantine": True,
    "scan_archives": True,
    "scan_only_risky": True,
    "max_file_size_mb": 100,
    "exclusions": [],
    "abusech_auth_key": "",
    "auto_update": True,
    "last_update": None,
}


class Settings:
    """Nastavení uložené v JSON souboru; bezpečné pro více vláken."""

    def __init__(self, path: Path | None = None):
        self.path = path or (data_dir() / "settings.json")
        self._lock = threading.RLock()
        self._data = dict(DEFAULTS)
        self.load()

    def load(self) -> None:
        with self._lock:
            try:
                stored = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(stored, dict):
                    self._data.update(stored)
            except (OSError, ValueError):
                pass
            if self._data.get("watch_folders") is None:
                self._data["watch_folders"] = default_watch_folders()

    def save(self) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._data, indent=2, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, self.path)

    def get(self, key: str):
        with self._lock:
            value = self._data.get(key, DEFAULTS.get(key))
            return list(value) if isinstance(value, list) else value

    def set(self, key: str, value) -> None:
        with self._lock:
            self._data[key] = value
            self.save()
