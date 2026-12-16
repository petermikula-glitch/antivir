"""Funkce specifické pro Windows: jedna instance, automatické spuštění, PowerShell,
spouštění s právy správce, digitální podpisy, režim nerušit, ikona."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import uuid

from . import APP_NAME
from .config import IS_WINDOWS, data_dir

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_mutex = None


# ------------------------------------------------------------------ instance
def acquire_single_instance() -> bool:
    """True, pokud žádná jiná instance programu neběží."""
    global _mutex
    if not IS_WINDOWS:
        return True
    import ctypes

    _mutex = ctypes.windll.kernel32.CreateMutexW(None, False, "Local\\AntivirSingleInstance")
    return ctypes.windll.kernel32.GetLastError() != 183  # ERROR_ALREADY_EXISTS


# ---------------------------------------------------------------- autostart
def _launch_command() -> str:
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" --minimized'
    pythonw = sys.executable.replace("python.exe", "pythonw.exe")
    return f'"{pythonw}" -m antivir --minimized'


def autostart_supported() -> bool:
    return IS_WINDOWS


def get_autostart() -> bool:
    if not IS_WINDOWS:
        return False
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            winreg.QueryValueEx(key, APP_NAME)
            return True
    except OSError:
        return False


def set_autostart(enabled: bool) -> None:
    if not IS_WINDOWS:
        return
    import winreg

    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
        if enabled:
            winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, _launch_command())
        else:
            try:
                winreg.DeleteValue(key, APP_NAME)
            except OSError:
                pass


# ------------------------------------------------------- nabídka Průzkumníka
CONTEXT_KEYS = (r"Software\Classes\*\shell\AntivirScan", r"Software\Classes\Directory\shell\AntivirScan",
                r"Software\Classes\Drive\shell\AntivirScan")


def _scan_command() -> tuple[str, str]:
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" --scan "%1"', f'"{sys.executable}",0'
    pythonw = sys.executable.replace("python.exe", "pythonw.exe")
    return f'"{pythonw}" -m antivir --scan "%1"', ""


def get_context_menu() -> bool:
    if not IS_WINDOWS:
        return False
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, CONTEXT_KEYS[0] + r"\command"):
            return True
    except OSError:
        return False


def set_context_menu(enabled: bool) -> None:
    """Položka „Skenovat Antivirem“ v nabídce pravého tlačítka (soubory, složky, disky).
    Ve Windows 11 je v nabídce „Zobrazit další možnosti“."""
    if not IS_WINDOWS:
        return
    import winreg

    command, icon = _scan_command()
    for key in CONTEXT_KEYS:
        if enabled:
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key) as k:
                winreg.SetValueEx(k, "", 0, winreg.REG_SZ, "Skenovat Antivirem")
                if icon:
                    winreg.SetValueEx(k, "Icon", 0, winreg.REG_SZ, icon)
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key + r"\command") as k:
                winreg.SetValueEx(k, "", 0, winreg.REG_SZ, command)
        else:
            for sub in (key + r"\command", key):
                try:
                    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
                except OSError:
                    pass


# ---------------------------------------------------------------- PowerShell
def run_powershell(script: str, timeout: int = 60) -> tuple[int, str]:
    """Spustí PowerShell skript skrytě; vrací (návratový kód, výstup v UTF-8)."""
    if not IS_WINDOWS:
        return 1, ""
    full = "[Console]::OutputEncoding = [Text.Encoding]::UTF8\n$ProgressPreference = 'SilentlyContinue'\n" + script
    tmp = data_dir() / "tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    path = tmp / f"ps_{uuid.uuid4().hex}.ps1"
    path.write_text(full, encoding="utf-8-sig")
    try:
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(path)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            creationflags=NO_WINDOW,
        )
    except (OSError, subprocess.TimeoutExpired):
        return 1, ""
    finally:
        try:
            path.unlink()
        except OSError:
            pass
    return proc.returncode, proc.stdout.decode("utf-8", errors="replace")


def powershell_json(script: str, timeout: int = 60):
    """Spustí skript končící ConvertTo-Json a vrátí rozparsovaný výsledek (nebo None)."""
    rc, out = run_powershell(script, timeout)
    out = out.strip().lstrip("﻿")
    if not out:
        return None
    try:
        return json.loads(out)
    except ValueError:
        return None


def ps_quote(text: str) -> str:
    """Řetězec v jednoduchých uvozovkách pro PowerShell."""
    return "'" + str(text).replace("'", "''") + "'"


def run_elevated_powershell(script: str, timeout: int = 300) -> bool:
    """Spustí skript s právy správce (zobrazí dotaz UAC). True = úspěch."""
    if not IS_WINDOWS:
        return False
    tmp = data_dir() / "tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    path = tmp / f"elev_{uuid.uuid4().hex}.ps1"
    path.write_text("$ErrorActionPreference = 'Stop'\n" + script + "\nexit 0\n", encoding="utf-8-sig")
    outer = (
        "try { $p = Start-Process -FilePath powershell.exe -Verb RunAs -WindowStyle Hidden -Wait -PassThru "
        f"-ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',{ps_quote(chr(34) + str(path) + chr(34))}); "
        "exit $p.ExitCode } catch { exit 1223 }"
    )
    try:
        rc, _ = run_powershell(outer, timeout)
    finally:
        try:
            path.unlink()
        except OSError:
            pass
    return rc == 0


# ------------------------------------------------------------------- DPAPI
def protect_secret(text: str) -> str:
    """Zašifruje text pro aktuálního uživatele Windows (DPAPI). Jinde vrací text beze změny."""
    if not text or not IS_WINDOWS:
        return text
    import base64

    out = _dpapi(text.encode("utf-8"), protect=True)
    return "dpapi:" + base64.b64encode(out).decode("ascii") if out is not None else text


def unprotect_secret(value: str) -> str:
    if not value or not value.startswith("dpapi:"):
        return value or ""
    if not IS_WINDOWS:
        return ""
    import base64

    try:
        out = _dpapi(base64.b64decode(value[6:]), protect=False)
    except ValueError:
        return ""
    return out.decode("utf-8", "replace") if out is not None else ""


def _dpapi(data: bytes, protect: bool) -> bytes | None:
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = BLOB()
    fn = ctypes.windll.crypt32.CryptProtectData if protect else ctypes.windll.crypt32.CryptUnprotectData
    ok = fn(ctypes.byref(blob_in), None, None, None, None, 0x1, ctypes.byref(blob_out))  # UI_FORBIDDEN
    if not ok:
        return None
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)


# ------------------------------------------------------------ digitální podpis
def get_signatures(paths: list[str]) -> dict[str, tuple[str, str]]:
    """Vrací {cesta: (stav, vydavatel)} – stav 'Valid', 'NotSigned', 'HashMismatch'…"""
    result: dict[str, tuple[str, str]] = {}
    paths = [p for p in dict.fromkeys(paths) if p and os.path.isfile(p)]
    if not IS_WINDOWS or not paths:
        return result
    for i in range(0, len(paths), 300):
        chunk = paths[i:i + 300]
        arr = ",".join(ps_quote(p) for p in chunk)
        data = powershell_json(
            f"@(Get-AuthenticodeSignature -FilePath @({arr}) -ErrorAction SilentlyContinue | ForEach-Object {{ "
            "[pscustomobject]@{p=$_.Path; s=[string]$_.Status; "
            "n=$(if ($_.SignerCertificate) { $_.SignerCertificate.GetNameInfo('SimpleName', $false) } else { '' })} }) "
            "| ConvertTo-Json -Compress",
            timeout=180,
        )
        if isinstance(data, dict):
            data = [data]
        for item in data or []:
            result[os.path.normcase(item.get("p", ""))] = (item.get("s", ""), item.get("n", "") or "")
    return result


def signature_label(info: tuple[str, str] | None) -> str:
    if not info:
        return ""
    status, signer = info
    if status == "Valid":
        return f"✔ {signer}" if signer else "✔ podepsáno"
    if status == "NotSigned":
        return "nepodepsáno"
    return f"⚠ neplatný podpis ({status})"


# ------------------------------------------------------------- režim nerušit
def user_is_busy() -> bool:
    """True při hře na celou obrazovku, prezentaci apod. (Windows SHQueryUserNotificationState)."""
    if not IS_WINDOWS:
        return False
    import ctypes

    state = ctypes.c_int(0)
    try:
        if ctypes.windll.shell32.SHQueryUserNotificationState(ctypes.byref(state)) != 0:
            return False
    except Exception:
        return False
    # 2 = BUSY (celá obrazovka), 3 = D3D hra, 4 = prezentace
    return state.value in (2, 3, 4)


# --------------------------------------------------------------------- různé
def open_location(path: str) -> None:
    """Otevře Průzkumníka s vybraným souborem."""
    if IS_WINDOWS:
        if os.path.exists(path):
            subprocess.Popen(["explorer", "/select,", os.path.normpath(path)])
        else:
            folder = os.path.dirname(path)
            if os.path.isdir(folder):
                os.startfile(folder)  # type: ignore[attr-defined]
    else:
        folder = path if os.path.isdir(path) else os.path.dirname(path)
        subprocess.Popen(["xdg-open", folder])


def open_file(path: str) -> None:
    """Otevře soubor ve výchozí aplikaci (např. zprávu HTML v prohlížeči)."""
    if IS_WINDOWS:
        os.startfile(path)  # type: ignore[attr-defined]
    else:
        subprocess.Popen(["xdg-open", path])


def open_uri(uri: str) -> None:
    """Otevře stránku nastavení Windows (např. ms-settings:windowsupdate)."""
    if IS_WINDOWS:
        os.startfile(uri)  # type: ignore[attr-defined]


def shield_image(size: int = 64, color: str = "#2e9d4f"):
    """Vykreslí ikonu štítu (Pillow)."""
    from PIL import Image, ImageDraw

    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    s = size / 64
    shield = [(32, 3), (58, 12), (56, 36), (32, 61), (8, 36), (6, 12)]
    d.polygon([(x * s, y * s) for x, y in shield], fill=color, outline="#ffffff")
    check = [(19, 32), (28, 42), (46, 21)]
    d.line([(x * s, y * s) for x, y in check], fill="#ffffff", width=max(2, int(6 * s)), joint="curve")
    return img
