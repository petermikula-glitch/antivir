"""Programy spouštěné automaticky se systémem (registr Run, složka Po spuštění,
naplánované úlohy) – výpis, kontrola a vypnutí / zapnutí."""

from __future__ import annotations

import json
import logging
import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from . import winutil
from .config import IS_WINDOWS, data_dir, startup_folders
from .scanner import ScanResult, Scanner

log = logging.getLogger(__name__)

RUN_KEYS = [
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
]
UNUSUAL_DIRS = ("\\temp\\", "\\tmp\\", "\\users\\public\\", "\\downloads\\", "\\appdata\\local\\temp\\",
                "\\$recycle.bin\\", "\\programdata\\")
KIND_LABELS = {"registry": "Registr", "startup": "Složka Po spuštění", "task": "Naplánovaná úloha"}


@dataclass
class AutorunEntry:
    kind: str
    location: str
    name: str
    command: str
    enabled: bool = True
    path: str | None = None
    result: ScanResult | None = None
    signature: str = ""
    notes: list[str] = field(default_factory=list)

    @property
    def id(self) -> str:
        return f"{self.kind}|{self.location}|{self.name}"

    @property
    def is_threat(self) -> bool:
        return self.result is not None and self.result.is_threat


def _store_path() -> Path:
    return data_dir() / "autoruns_disabled.json"


def _load_store() -> dict:
    try:
        return json.loads(_store_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save_store(store: dict) -> None:
    _store_path().write_text(json.dumps(store, ensure_ascii=False, indent=2), encoding="utf-8")


def resolve_path(command: str) -> str | None:
    """Z příkazového řádku zjistí cestu ke spouštěnému souboru."""
    if not command:
        return None
    cmd = os.path.expandvars(command.strip())
    exe = None
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        exe = cmd[1:end] if end > 0 else cmd.strip('"')
        rest = cmd[end + 1:].strip() if end > 0 else ""
    else:
        parts = cmd.split(" ")
        rest = ""
        for i in range(len(parts), 0, -1):
            candidate = " ".join(parts[:i])
            if os.path.isfile(candidate):
                exe, rest = candidate, " ".join(parts[i:])
                break
        if exe is None:
            exe, rest = parts[0], " ".join(parts[1:])
    # rundll32 "C:\x.dll",Vstup  -> kontroluje se DLL
    if os.path.basename(exe).lower() == "rundll32.exe" and rest:
        target = rest.strip()
        if target.startswith('"'):
            target = target[1:].split('"', 1)[0]
        else:
            target = target.split(",", 1)[0]
        exe = target.split(",", 1)[0]
    if not os.path.isabs(exe):
        found = shutil.which(exe)
        if found:
            exe = found
    return exe


# ------------------------------------------------------------------- výpis
def _hive(name: str):
    import winreg

    return winreg.HKEY_CURRENT_USER if name == "HKCU" else winreg.HKEY_LOCAL_MACHINE


def list_registry() -> list[AutorunEntry]:
    entries = []
    if not IS_WINDOWS:
        return entries
    import winreg

    for hive, key in RUN_KEYS:
        try:
            with winreg.OpenKey(_hive(hive), key) as k:
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    i += 1
                    if isinstance(value, str) and value:
                        entries.append(AutorunEntry("registry", f"{hive}\\{key}", name or "(výchozí)", value))
        except OSError:
            continue
    return entries


def list_startup_folder(folders: list[Path] | None = None) -> list[AutorunEntry]:
    entries = []
    for folder in folders if folders is not None else startup_folders():
        if not folder.is_dir():
            continue
        for f in folder.iterdir():
            if f.is_file() and f.name.lower() != "desktop.ini":
                target = _resolve_shortcut(str(f)) if f.suffix.lower() == ".lnk" else str(f)
                entries.append(AutorunEntry("startup", str(folder), f.name, target or str(f)))
    return entries


def _resolve_shortcut(path: str) -> str | None:
    if not IS_WINDOWS:
        return None
    out = winutil.powershell_json(
        f"$s = (New-Object -ComObject WScript.Shell).CreateShortcut({winutil.ps_quote(path)}); "
        "[pscustomobject]@{t=$s.TargetPath; a=$s.Arguments} | ConvertTo-Json -Compress", timeout=20)
    if isinstance(out, dict) and out.get("t"):
        return f'"{out["t"]}" {out.get("a") or ""}'.strip()
    return None


def list_tasks() -> list[AutorunEntry]:
    """Naplánované úlohy mimo Microsoft."""
    if not IS_WINDOWS:
        return []
    data = winutil.powershell_json(
        "@(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' } "
        "| ForEach-Object { [pscustomobject]@{ n=$_.TaskName; p=$_.TaskPath; s=[string]$_.State; "
        "c=(@($_.Actions | Where-Object { $_.Execute } | ForEach-Object { "
        "if ($_.Arguments) { '\"' + $_.Execute + '\" ' + $_.Arguments } else { '\"' + $_.Execute + '\"' } }) -join ' ; ') } }) "
        "| ConvertTo-Json -Compress", timeout=60)
    if isinstance(data, dict):
        data = [data]
    entries = []
    for t in data or []:
        if not t.get("c"):
            continue
        entries.append(AutorunEntry("task", t.get("p", "\\"), t.get("n", ""), t["c"].split(" ; ")[0],
                                    enabled=t.get("s") != "Disabled"))
    return entries


def list_disabled_by_us() -> list[AutorunEntry]:
    entries = []
    for key, item in _load_store().items():
        kind, location, name = key.split("|", 2)
        if kind == "task":
            continue  # úlohy se vypisují přímo ze systému
        entries.append(AutorunEntry(kind, location, name, item.get("command", ""), enabled=False))
    return entries


def list_all() -> list[AutorunEntry]:
    entries = list_registry() + list_startup_folder() + list_tasks() + list_disabled_by_us()
    for e in entries:
        e.path = resolve_path(e.command)
    return entries


def inspect(entries: list[AutorunEntry], scanner: Scanner, with_signatures: bool = True) -> None:
    """Zkontroluje soubory položek (antivir, podpis, neobvyklé umístění)."""
    paths = [e.path for e in entries if e.path and os.path.isfile(e.path)]
    sigs = winutil.get_signatures(paths) if with_signatures else {}
    for e in entries:
        e.notes.clear()
        if not e.path or not os.path.isfile(e.path):
            if e.enabled:
                e.notes.append("soubor neexistuje")
            continue
        e.result = scanner.scan_file(e.path)
        info = sigs.get(os.path.normcase(e.path))
        e.signature = winutil.signature_label(info)
        low = os.path.normcase(e.path).lower()
        if any(d in low for d in UNUSUAL_DIRS):
            e.notes.append("neobvyklé umístění")
        if IS_WINDOWS and info and info[0] != "Valid":
            e.notes.append("bez platného podpisu")


# ---------------------------------------------------------- vypnutí/zapnutí
def disable(entry: AutorunEntry) -> bool:
    store = _load_store()
    if entry.kind == "registry":
        hive, key = entry.location.split("\\", 1)
        ok = _reg_delete(hive, key, entry.name)
    elif entry.kind == "startup":
        dest_dir = data_dir() / "disabled_startup"
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / entry.name
        try:
            shutil.move(os.path.join(entry.location, entry.name), dest)
            ok = True
        except OSError as exc:
            log.error("Nelze přesunout %s: %s", entry.name, exc)
            ok = False
    elif entry.kind == "task":
        ok = _task_enable(entry, False)
    else:
        return False
    if ok:
        if entry.kind != "task":
            store[entry.id] = {"command": entry.command}
            _save_store(store)
        entry.enabled = False
        log.info("Vypnuto automatické spuštění: %s", entry.name)
    return ok


def enable(entry: AutorunEntry) -> bool:
    store = _load_store()
    if entry.kind == "registry":
        hive, key = entry.location.split("\\", 1)
        ok = _reg_set(hive, key, entry.name, store.get(entry.id, {}).get("command", entry.command))
    elif entry.kind == "startup":
        src = data_dir() / "disabled_startup" / entry.name
        try:
            shutil.move(src, os.path.join(entry.location, entry.name))
            ok = True
        except OSError as exc:
            log.error("Nelze obnovit %s: %s", entry.name, exc)
            ok = False
    elif entry.kind == "task":
        ok = _task_enable(entry, True)
    else:
        return False
    if ok:
        store.pop(entry.id, None)
        _save_store(store)
        entry.enabled = True
        log.info("Zapnuto automatické spuštění: %s", entry.name)
    return ok


def _reg_delete(hive: str, key: str, name: str) -> bool:
    import winreg

    try:
        with winreg.OpenKey(_hive(hive), key, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, name)
        return True
    except PermissionError:
        ps_path = winutil.ps_quote(("HKLM:\\" if hive == "HKLM" else "HKCU:\\") + key)
        return winutil.run_elevated_powershell(
            f"Remove-ItemProperty -Path {ps_path} -Name {winutil.ps_quote(name)}")
    except OSError:
        return False


def _reg_set(hive: str, key: str, name: str, value: str) -> bool:
    import winreg

    try:
        with winreg.CreateKeyEx(_hive(hive), key, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, value)
        return True
    except PermissionError:
        ps_path = winutil.ps_quote(("HKLM:\\" if hive == "HKLM" else "HKCU:\\") + key)
        return winutil.run_elevated_powershell(
            f"New-ItemProperty -Path {ps_path} -Name {winutil.ps_quote(name)} "
            f"-Value {winutil.ps_quote(value)} -PropertyType String -Force | Out-Null")
    except OSError:
        return False


def _task_enable(entry: AutorunEntry, enabled: bool) -> bool:
    verb = "Enable-ScheduledTask" if enabled else "Disable-ScheduledTask"
    script = (f"{verb} -TaskPath {winutil.ps_quote(entry.location)} "
              f"-TaskName {winutil.ps_quote(entry.name)} -ErrorAction Stop | Out-Null")
    rc, _ = winutil.run_powershell(script, timeout=60)
    if rc == 0:
        return True
    return winutil.run_elevated_powershell(script)

