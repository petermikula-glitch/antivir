"""Zpevnění Windows proti ClickFix a škodlivým skriptům z e-mailu.

1. Skripty (.hta, .js, .jse, .vbs, .vbe, .wsf) se po dvojkliku neotevřou ve Windows Script Hostu
   nebo v mshta, ale v Poznámkovém bloku. Tyto typy souborů běžný uživatel nespouští – zato je
   posílají útočníci v přílohách a falešné „aktualizace Windows“ spouštějí škodlivý kód přes mshta.
2. Volitelně vypne okno Spustit (Win+R), do kterého podvod ClickFix navádí vložit příkaz.
3. Automatické přehrávání (AutoPlay): po připojení flash disku Windows nenabízí rovnou spustit jeho obsah.

Vše se zapisuje jen do větve aktuálního uživatele (HKCU, bez práv správce) a jde to vrátit.
"""

from __future__ import annotations

import logging

from .config import IS_WINDOWS

log = logging.getLogger(__name__)

SCRIPT_TYPES = (".hta", ".js", ".jse", ".vbs", ".vbe", ".wsf")
# Programy, které soubor spustí (ne jen otevřou k úpravě).
RUNNERS = ("wscript", "cscript", "mshta")
NOTEPAD = r'"%SystemRoot%\system32\notepad.exe" "%1"'
MARK = "AntivirSafeOpen"
CLASSES = r"Software\Classes"
USER_CHOICE = r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{}\UserChoice"
POLICY = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"
AUTOPLAY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers"
DRIVE_REMOVABLE = 0x04  # bit hodnoty NoDriveTypeAutoRun pro vyměnitelné disky


def _read(hive, key: str, value: str = ""):
    import winreg

    try:
        with winreg.OpenKey(hive, key) as k:
            return winreg.QueryValueEx(k, value)[0]
    except OSError:
        return None


def progid(ext: str) -> str | None:
    """ProgID, kterým Průzkumník soubor otevře (volba uživatele má přednost)."""
    import winreg

    chosen = _read(winreg.HKEY_CURRENT_USER, USER_CHOICE.format(ext), "ProgId")
    if chosen:
        return str(chosen)
    value = _read(winreg.HKEY_CLASSES_ROOT, ext)
    return str(value) if value else None


def open_command(prog: str) -> str | None:
    """Příkaz výchozí akce (dvojklik) pro ProgID."""
    import winreg

    verb = _read(winreg.HKEY_CLASSES_ROOT, rf"{prog}\shell") or "open"
    for v in dict.fromkeys([str(verb).split(",")[0].strip() or "open", "open"]):
        cmd = _read(winreg.HKEY_CLASSES_ROOT, rf"{prog}\shell\{v}\command")
        if cmd:
            return str(cmd)
    return None


def runs(command: str | None) -> bool:
    return bool(command) and any(r in command.lower() for r in RUNNERS)


def script_status() -> dict[str, bool]:
    """{přípona: True, když se soubor po dvojkliku spustí}. Mimo Windows prázdné."""
    if not IS_WINDOWS:
        return {}
    out = {}
    for ext in SCRIPT_TYPES:
        prog = progid(ext)
        out[ext] = bool(prog) and runs(open_command(prog))
    return out


def scripts_protected(status: dict[str, bool] | None = None) -> bool | None:
    """True = žádný skript se dvojklikem nespustí, False = některý ano, None = nelze zjistit."""
    status = script_status() if status is None else status
    if not status:
        return None
    return not any(status.values())


def _notify_assoc_change() -> None:
    try:
        import ctypes

        ctypes.windll.shell32.SHChangeNotify(0x08000000, 0, None, None)  # SHCNE_ASSOCCHANGED
    except Exception:
        pass


def protect_scripts() -> list[str]:
    """Skripty otevírat v Poznámkovém bloku. Vrací přípony, které se změnily."""
    import winreg

    changed = []
    for ext, running in script_status().items():
        if not running:
            continue
        prog = progid(ext)
        verb = str(_read(winreg.HKEY_CLASSES_ROOT, rf"{prog}\shell") or "open").split(",")[0].strip() or "open"
        base = rf"{CLASSES}\{prog}\shell"
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"{base}\{verb}\command") as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_EXPAND_SZ, NOTEPAD)
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"{base}\{verb}") as k:
            winreg.SetValueEx(k, MARK, 0, winreg.REG_SZ, ext)
        changed.append(ext)
        log.info("Skripty %s (%s) se budou otevírat v Poznámkovém bloku", ext, prog)
    if changed:
        _notify_assoc_change()
    return changed


def _delete_if_empty(key: str) -> None:
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as k:
            subkeys, values, _ = winreg.QueryInfoKey(k)
        if subkeys == 0 and values == 0:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key)
    except OSError:
        pass


def unprotect_scripts() -> list[str]:
    """Vrátí původní chování (odstraní jen to, co zapsal Antivir)."""
    import winreg

    restored = []
    progs = {p for p in (progid(ext) for ext in SCRIPT_TYPES) if p}
    for prog in progs:
        base = rf"{CLASSES}\{prog}\shell"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, base) as k:
                verbs = [winreg.EnumKey(k, i) for i in range(winreg.QueryInfoKey(k)[0])]
        except OSError:
            continue
        for verb in verbs:
            ext = _read(winreg.HKEY_CURRENT_USER, rf"{base}\{verb}", MARK)
            if not ext:
                continue
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, rf"{base}\{verb}\command")
            except OSError:
                pass
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, rf"{base}\{verb}", 0, winreg.KEY_SET_VALUE) as k:
                    winreg.DeleteValue(k, MARK)
            except OSError:
                pass
            for key in (rf"{base}\{verb}", base, rf"{CLASSES}\{prog}"):
                _delete_if_empty(key)
            restored.append(str(ext))
    if restored:
        _notify_assoc_change()
    return restored


# ---------------------------------------------------------------- okno Spustit
def run_dialog_disabled() -> bool:
    if not IS_WINDOWS:
        return False
    import winreg

    return _read(winreg.HKEY_CURRENT_USER, POLICY, "NoRun") == 1


def set_run_dialog_disabled(disabled: bool) -> None:
    """Zakáže/povolí okno Spustit (Win+R) pro aktuálního uživatele."""
    import winreg

    if disabled:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, POLICY) as k:
            winreg.SetValueEx(k, "NoRun", 0, winreg.REG_DWORD, 1)
    else:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, POLICY, 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, "NoRun")
        except OSError:
            pass
    try:  # Průzkumník si zásady načte znovu (jinak až po odhlášení)
        import ctypes

        result = ctypes.c_ulong()
        ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x001A, 0, "Policy", 0x0002, 3000, ctypes.byref(result))
    except Exception:
        pass
    log.info("Okno Spustit (Win+R): %s", "zakázáno" if disabled else "povoleno")


# ------------------------------------------------------- automatické přehrávání
def autoplay_off(disable_autoplay, no_drive_user, no_drive_machine) -> bool:
    """Je AutoPlay pro flash disky vypnuté? (přepínač v Nastavení nebo zásada NoDriveTypeAutoRun)"""
    if disable_autoplay == 1:
        return True
    return any(isinstance(v, int) and v & DRIVE_REMOVABLE for v in (no_drive_user, no_drive_machine))


def autoplay_disabled() -> bool | None:
    """True = vypnuto, False = zapnuto, None = nelze zjistit (jiný systém než Windows)."""
    if not IS_WINDOWS:
        return None
    import winreg

    return autoplay_off(_read(winreg.HKEY_CURRENT_USER, AUTOPLAY, "DisableAutoplay"),
                        _read(winreg.HKEY_CURRENT_USER, POLICY, "NoDriveTypeAutoRun"),
                        _read(winreg.HKEY_LOCAL_MACHINE, POLICY, "NoDriveTypeAutoRun"))


def set_autoplay_disabled(disabled: bool) -> None:
    """Stejné jako přepínač Nastavení → Bluetooth a zařízení → Automatické přehrávání (jen tento uživatel)."""
    import winreg

    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, AUTOPLAY) as k:
        winreg.SetValueEx(k, "DisableAutoplay", 0, winreg.REG_DWORD, 1 if disabled else 0)
    log.info("Automatické přehrávání: %s", "vypnuto" if disabled else "zapnuto")
