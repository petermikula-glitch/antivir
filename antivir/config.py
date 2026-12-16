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


def default_protected_folders() -> list[str]:
    """Složky chráněné proti ransomwaru (dokumenty, fotky…)."""
    names = ["Documents", "Pictures", "Desktop", "Videos", "Music"]
    return [str(p) for p in (_known_folder(n) for n in names) if p.is_dir()]


def removable_drives() -> list[str]:
    """Připojené vyměnitelné disky (USB flash disky, karty)."""
    if not IS_WINDOWS:
        return []
    import ctypes

    drives = []
    bitmask = ctypes.windll.kernel32.GetLogicalDrives()
    for i, letter in enumerate(string.ascii_uppercase):
        if bitmask & (1 << i):
            root = f"{letter}:\\"
            if ctypes.windll.kernel32.GetDriveTypeW(root) == 2:  # DRIVE_REMOVABLE
                drives.append(root)
    return drives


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
    # Ochrana proti ransomwaru
    "ransomware_enabled": True,
    "ransomware_folders": None,  # None = výchozí složky
    "ransomware_canaries": True,
    "ransomware_trusted": [],
    # Síťový štít
    "netshield_enabled": True,
    # USB štít
    "usb_autoscan": True,
    # Plánované skenování: off / daily / weekly
    "scheduled_scan": "weekly",
    "scheduled_day": 6,  # 0 = pondělí … 6 = neděle
    "scheduled_time": "12:00",
    "last_scheduled_scan": None,
    # Detekce v1.3
    "scan_cache": True,
    "trust_microsoft_signed": True,
    "yara_forge_enabled": True,
    "last_forge_update": None,
    "vt_api_key": "",  # šifrováno přes DPAPI
    "vt_auto": True,
    "vt_day": "",
    "vt_count": 0,
    "behavior_enabled": True,
    "behavior_trusted": [],
    # v1.4
    "device_guard_enabled": True,
    "device_trusted": [],
    "weekly_report": True,
    "last_report": None,
    "dns_provider": "",
    # v1.5
    "motw_check": True,              # přísnější kontrola programů stažených z internetu
    "watch_email_attachments": True,  # sledovat složky s přílohami Outlooku
    "auto_app_updates": False,       # jednou týdně aktualizovat aplikace přes winget
    "last_auto_app_update": None,
    "auto_app_exclude": [],
    "native_toasts": True,
    "theme": "system",               # system / light / dark
    "scan_threads": 0,               # 0 = automaticky podle procesoru
    # v1.6
    "scan_macros": True,             # rozbor maker v dokumentech Office
    "clipboard_guard": True,         # ochrana schránky (podvržené účty a adresy, nebezpečné odkazy)
    "sysguard_enabled": True,        # hlídání spouštění, hosts, DNS a proxy v reálném čase
    "wizard_done": None,
    # v1.7
    "clickfix_guard": True,          # nebezpečné příkazy ve schránce a v okně Spustit (podvod ClickFix)
    "credential_guard": True,        # neznámé programy sahající na hesla a cookies prohlížečů
    "credential_trusted": [],
    "extension_watch": True,         # nová rozšíření prohlížečů a nová oprávnění
    "ext_alerted": [],               # škodlivá rozšíření, na která už Antivir upozornil
    "ui_last_seen": 0.0,             # kdy uživatel naposledy zavřel okno (souhrn „Zatímco jste byli pryč“)
    "usb_trap_fix": True,            # past se zástupci na flash discích
    "scan_memory": True,             # YARA v paměti nepodepsaných procesů
    "self_protect": True,            # hlídací úloha: znovu spustit Antivir, když ho něco ukončí
    "integrity_check": True,         # kontrola vlastních souborů
    "security_score": None,          # [skóre, rada, čas]
    # Aktualizace aplikace z GitHub Releases
    "app_auto_update": True,
    "update_repo": "petermikula-glitch/antivir",
    "github_token": "",  # šifrováno přes DPAPI; nutné jen pro soukromý repozitář
    "app_update_prerelease": False,
    "last_app_check": None,
    "skipped_version": "",
    # Čištění PC
    "maintenance_enabled": False,
    "maintenance_categories": [],
    "last_maintenance": None,
    "last_cleaned_bytes": 0,
    "disk_warn_percent": 10,
    # Ostatní
    "dnd_mode": True,
    "power_saver": True,
    "shred_passes": 1,
    "stats_blocked": 0,
    "last_scan": None,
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
            if self._data.get("ransomware_folders") is None:
                self._data["ransomware_folders"] = default_protected_folders()
            if self._data.get("last_scheduled_scan") is None:
                import time

                # Plán začíná běžet od první instalace, ne zpětně.
                self._data["last_scheduled_scan"] = time.time()

    def save(self) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._data, indent=2, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, self.path)

    def snapshot(self) -> dict:
        """Kopie všech hodnot (např. pro diagnostiku)."""
        with self._lock:
            return json.loads(json.dumps(self._data))

    def get(self, key: str):
        with self._lock:
            value = self._data.get(key, DEFAULTS.get(key))
            return list(value) if isinstance(value, list) else value

    def set(self, key: str, value) -> None:
        with self._lock:
            self._data[key] = value
            self.save()

    def increment(self, key: str, by: int = 1) -> int:
        with self._lock:
            value = int(self._data.get(key) or 0) + by
            self._data[key] = value
            self.save()
            return value
