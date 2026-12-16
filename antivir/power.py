"""Šetrný režim: náročné úlohy počkají na napájení ze sítě a na chvíli, kdy počítač nikdo nepoužívá."""

from __future__ import annotations

from .config import IS_WINDOWS

IDLE_SECONDS = 180            # plánovaný sken počká, až se počítač 3 minuty nepoužívá…
MAX_IDLE_WAIT = 2 * 3600      # …nejdéle však 2 hodiny po plánovaném čase
MAX_BATTERY_WAIT = 24 * 3600  # na baterii se odkládá nejdéle o den (notebook stále na baterii)


def on_battery() -> bool:
    """True, když notebook běží z baterie (počítač bez baterie → False)."""
    try:
        import psutil

        battery = psutil.sensors_battery()
    except Exception:
        return False
    return battery is not None and battery.power_plugged is False


def idle_seconds() -> float | None:
    """Jak dlouho uživatel nesáhl na klávesnici ani myš (None = nelze zjistit)."""
    if not IS_WINDOWS:
        return None
    import ctypes

    class LASTINPUTINFO(ctypes.Structure):
        _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]

    info = LASTINPUTINFO(ctypes.sizeof(LASTINPUTINFO), 0)
    try:
        if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(info)):
            return None
        now = ctypes.windll.kernel32.GetTickCount() & 0xFFFFFFFF
    except Exception:
        return None
    return ((now - info.dwTime) & 0xFFFFFFFF) / 1000.0


def heavy_task_blocked(settings, battery: bool | None = None) -> str | None:
    """Důvod odložit náročnou úlohu na pozadí (údržba, aktualizace aplikací), jinak None."""
    if not settings.get("power_saver"):
        return None
    if on_battery() if battery is None else battery:
        return "počítač běží na baterii"
    return None


def scan_wait_reason(settings, waited: float, battery: bool | None = None, idle: float | None = -1.0) -> str | None:
    """Důvod ještě odložit plánovaný sken (`waited` = sekund od plánovaného času), jinak None."""
    if not settings.get("power_saver"):
        return None
    if (on_battery() if battery is None else battery) and waited < MAX_BATTERY_WAIT:
        return "počítač běží na baterii"
    if idle == -1.0:
        idle = idle_seconds()
    if idle is not None and idle < IDLE_SECONDS and waited < MAX_IDLE_WAIT:
        return "počítač se právě používá"
    return None
