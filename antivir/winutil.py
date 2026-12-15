"""Funkce specifické pro Windows: jedna instance, automatické spuštění, ikona."""

from __future__ import annotations

import os
import subprocess
import sys

from . import APP_NAME
from .config import IS_WINDOWS

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
_mutex = None


def acquire_single_instance() -> bool:
    """True, pokud žádná jiná instance programu neběží."""
    global _mutex
    if not IS_WINDOWS:
        return True
    import ctypes

    _mutex = ctypes.windll.kernel32.CreateMutexW(None, False, "Local\\AntivirSingleInstance")
    return ctypes.windll.kernel32.GetLastError() != 183  # ERROR_ALREADY_EXISTS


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
