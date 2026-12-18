"""Druhý názor od Microsoft Defenderu (MpCmdRun.exe), pokud je v systému k dispozici."""

from __future__ import annotations

import glob
import logging
import os
import re
import subprocess
from functools import lru_cache
from pathlib import Path

from .config import IS_WINDOWS

log = logging.getLogger(__name__)

THREAT_RE = re.compile(r"Threat\s*:\s*(.+)", re.I)


@lru_cache(maxsize=1)
def find_mpcmdrun() -> str | None:
    if not IS_WINDOWS:
        return None
    candidates: list[str] = []
    programdata = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
    platform = glob.glob(os.path.join(programdata, "Microsoft", "Windows Defender", "Platform", "*", "MpCmdRun.exe"))

    def version_key(p: str):
        ver = Path(p).parent.name.split("-")[0]
        return tuple(int(x) if x.isdigit() else 0 for x in ver.split("."))

    candidates += sorted(platform, key=version_key, reverse=True)
    programfiles = os.environ.get("ProgramFiles", r"C:\Program Files")
    candidates.append(os.path.join(programfiles, "Windows Defender", "MpCmdRun.exe"))
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


def available() -> bool:
    return find_mpcmdrun() is not None


def scan_file(path: str, timeout: int = 120) -> tuple[bool | None, str | None]:
    """Vrací (nalezena_hrozba, název). None znamená, že sken neproběhl."""
    exe = find_mpcmdrun()
    if not exe:
        return None, None
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            [exe, "-Scan", "-ScanType", "3", "-File", path, "-DisableRemediation"],
            capture_output=True,
            timeout=timeout,
            creationflags=flags,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        log.debug("Defender sken selhal: %s", exc)
        return None, None
    if proc.returncode == 0:
        return False, None
    if proc.returncode == 2:
        out = proc.stdout.decode("utf-8", errors="ignore")
        m = THREAT_RE.search(out)
        return True, (m.group(1).strip() if m else "hrozba nalezena")
    return None, None


# ------------------------------------------------ řízený přístup ke složkám
CFA_KEYS = (r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access",
            r"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access")
CFA_BLOCK = 1  # 0 vypnuto, 1 blokovat, 2 jen auditovat, 3/4 jen zápis na disk (ne soubory)
CFA_MARKER = "defender-allowed.txt"  # Antivir se už povolil (cesta k Antivir.exe)
REPUTATION_RULE = "01443614-cd74-433a-b99e-2ecdc07bfc25"  # ASR: blokovat neznámé a nové programy


def _reg_reader():
    import winreg

    def read(key: str, value: str | None = None):
        """value=None → seznam názvů hodnot klíče; jinak hodnota (None, když chybí)."""
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as k:
                if value is not None:
                    return winreg.QueryValueEx(k, value)[0]
                names, i = [], 0
                while True:
                    try:
                        names.append(winreg.EnumValue(k, i)[0])
                    except OSError:
                        return names
                    i += 1
        except FileNotFoundError:
            return None
    return read


def cfa_mode(reader=None) -> int | None:
    """Stav řízeného přístupu ke složkám, None = nelze zjistit.

    Nejdřív registr (bez PowerShellu). Klíče Defenderu ale běžný uživatel často nepřečte – pak platí stav
    zjištěný Kontrolou zabezpečení (Get-MpPreference), nebo že Defender zápis Antiviru už jednou zablokoval."""
    if reader is None:
        if not IS_WINDOWS:
            return None
        reader = _reg_reader()
    try:
        for key in CFA_KEYS:  # zásada (GPO/Intune) má přednost
            value = reader(key, "EnableControlledFolderAccess")
            if value is not None:
                return int(value)
    except (OSError, ValueError, TypeError):
        return cached_cfa_mode()
    cached = cached_cfa_mode()
    return 0 if cached is None else cached


CFA_CACHE = "defender-cfa.txt"


def remember_cfa_mode(mode) -> None:
    from .config import data_dir

    try:
        path = data_dir() / CFA_CACHE
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(str(int(mode)), encoding="utf-8")
    except (OSError, ValueError, TypeError):
        pass


def cached_cfa_mode() -> int | None:
    from .config import data_dir

    try:
        return int((data_dir() / CFA_CACHE).read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


def _marker_path() -> Path:
    from .config import data_dir

    return data_dir() / CFA_MARKER


def cfa_app_allowed(exe: str, reader=None) -> bool | None:
    """Smí program měnit chráněné složky? Seznam povolených programů běžný uživatel často nepřečte –
    pak rozhoduje značka, kterou si Antivir uloží, když se povolí sám."""
    norm = os.path.normcase(os.path.abspath(exe))
    try:
        if _marker_path().read_text(encoding="utf-8").strip() == norm:
            return True
    except OSError:
        pass
    if reader is None:
        if not IS_WINDOWS:
            return None
        reader = _reg_reader()
    unknown = False
    for key in CFA_KEYS:
        try:
            names = reader(key + r"\AllowedApplications")
        except OSError:  # přístup odepřen
            unknown = True
            continue
        if names and norm in {os.path.normcase(n) for n in names}:
            return True
    return None if unknown else False


def mark_cfa_allowed(exe: str) -> None:
    try:
        path = _marker_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(os.path.normcase(os.path.abspath(exe)), encoding="utf-8")
    except OSError as exc:
        log.debug("Značku povolení nelze uložit: %s", exc)


def cfa_blocks(exe: str | None, mode: int | None = None, allowed: bool | None = None) -> bool:
    """True, když by Defender Antiviru zakázal měnit soubory v chráněných složkách (a ukázal oznámení)."""
    mode = cfa_mode() if mode is None else mode
    if not exe or (mode is not None and mode != CFA_BLOCK):
        return False  # (stav neznámý → raději nezapisovat, Defender by každý pokus oznámil)
    if allowed is None:
        allowed = cfa_app_allowed(exe)
    return allowed is not True


def self_allowed(exe: str | None) -> bool:
    """Povolil se už Antivir (z této cesty) ve zpřísněném Defenderu? Podle značky, registr nečte."""
    if not exe:
        return False
    try:
        return _marker_path().read_text(encoding="utf-8").strip() == os.path.normcase(os.path.abspath(exe))
    except OSError:
        return False


def allow_self_steps(exe: str) -> list[str]:
    """Příkaz PowerShellu (pro správce), aby řízený přístup ke složkám dovolil Antiviru vytvářet v Dokumentech
    apod. návnady proti ransomwaru a přesouvat odtud hrozby do karantény. (Výjimky z pravidel ASR si Antivir
    nezapisuje – program, který sám sebe vyjímá z ochrany Defenderu, vypadá jako malware.)"""
    from .winutil import ps_quote

    return [f"Add-MpPreference -ControlledFolderAccessAllowedApplications {ps_quote(exe)}"]


def app_exe() -> str | None:
    """Cesta k Antivir.exe (jen u sestaveného programu; ve vývoji None)."""
    import sys

    return sys.executable if getattr(sys, "frozen", False) else None
