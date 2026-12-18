"""Funkce specifické pro Windows: jedna instance, automatické spuštění, PowerShell,
spouštění s právy správce, digitální podpisy, režim nerušit, ikona."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

from . import APP_NAME
from .config import IS_WINDOWS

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


def release_single_instance() -> None:
    """Uvolní zámek jediné instance hned (ne až s koncem procesu) – instalátor aktualizace na něj čeká."""
    global _mutex
    if not IS_WINDOWS or not _mutex:
        return
    import ctypes

    ctypes.windll.kernel32.CloseHandle(_mutex)
    _mutex = None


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
# Skripty se předávají přímo parametrem -Command, ne jako dočasný soubor .ps1 spuštěný s
# „-ExecutionPolicy Bypass“: obcházení zásad a skryté skripty v dočasné složce jsou typické pro malware
# a Defender (detekce chování, např. Behavior:Win32/Execution.A!ml) za ně Antivir.exe odstranil.
# Na parametr -Command se zásady spouštění skriptů nevztahují.
MAX_COMMAND = 30000  # příkazový řádek Windows má nejvýš 32 767 znaků
_STDIN_RUNNER = ("$s = [IO.StreamReader]::new([Console]::OpenStandardInput(), [Text.Encoding]::UTF8).ReadToEnd(); "
                 "& ([scriptblock]::Create($s))")


def powershell_command(script: str) -> list[str]:
    """Argumenty pro powershell.exe, které skript předají parametrem -Command (bez dočasného souboru)."""
    return ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script]


def run_powershell(script: str, timeout: int = 60) -> tuple[int, str]:
    """Spustí PowerShell skript skrytě; vrací (návratový kód, výstup v UTF-8)."""
    if not IS_WINDOWS:
        return 1, ""
    full = "[Console]::OutputEncoding = [Text.Encoding]::UTF8\n$ProgressPreference = 'SilentlyContinue'\n" + script
    # PSModulePath zděděný z PowerShellu 7 (Antivir spuštěný z terminálu pwsh) by Windows PowerShellu
    # podstrčil nekompatibilní moduly – např. Get-AuthenticodeSignature by se pak vůbec nenačetl.
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    if len(subprocess.list2cmdline(powershell_command(full))) <= MAX_COMMAND:
        args, stdin_data = powershell_command(full), None
    else:  # dlouhý skript (např. podpisy stovek souborů) přes standardní vstup
        args, stdin_data = powershell_command(_STDIN_RUNNER), full.encode("utf-8")
    try:
        proc = subprocess.run(
            args,
            input=stdin_data,
            stdin=subprocess.DEVNULL if stdin_data is None else None,
            capture_output=True,
            timeout=timeout,
            creationflags=NO_WINDOW,
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired):
        return 1, ""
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


def elevated_parameters(script: str) -> str:
    """Parametry pro powershell.exe spuštěný s právy správce. Skript je přímo v parametrech: soubor
    v uživatelské složce by mohl do spuštění podvrhnout jiný program (a získat tak práva správce)."""
    full = "$ErrorActionPreference = 'Stop'\n" + script + "\nexit 0\n"
    return subprocess.list2cmdline(powershell_command(full)[1:])


def run_elevated_powershell(script: str, timeout: int = 300) -> bool:
    """Spustí skript s právy správce (zobrazí dotaz UAC). True = úspěch."""
    if not IS_WINDOWS:
        return False
    params = elevated_parameters(script)
    if len(params) > MAX_COMMAND:
        raise ValueError("skript pro správce je příliš dlouhý")
    import ctypes
    from ctypes import wintypes

    class SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("fMask", ctypes.c_ulong), ("hwnd", wintypes.HWND),
                    ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR),
                    ("lpParameters", wintypes.LPCWSTR), ("lpDirectory", wintypes.LPCWSTR),
                    ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE), ("lpIDList", ctypes.c_void_p),
                    ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY), ("dwHotKey", wintypes.DWORD),
                    ("hIconOrMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]

    SEE_MASK_NOCLOSEPROCESS, SEE_MASK_NOASYNC, SW_HIDE = 0x40, 0x100, 0
    info = SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC
    info.lpVerb = "runas"
    info.lpFile = "powershell.exe"
    info.lpParameters = params
    info.nShow = SW_HIDE
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    # ShellExecuteEx může využít rozšíření Průzkumníka (COM) – vlákno musí mít COM inicializovaný.
    ctypes.windll.ole32.CoInitializeEx(None, 0x2 | 0x4)  # APARTMENTTHREADED | DISABLE_OLE1DDE
    if not shell32.ShellExecuteExW(ctypes.byref(info)) or not info.hProcess:
        return False  # 1223 = uživatel dotaz UAC zrušil
    try:
        if kernel32.WaitForSingleObject(info.hProcess, int(timeout * 1000)) != 0:
            return False
        code = wintypes.DWORD()
        if not kernel32.GetExitCodeProcess(info.hProcess, ctypes.byref(code)):
            return False
        return code.value == 0
    finally:
        kernel32.CloseHandle(info.hProcess)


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
def get_signatures(paths: list[str], native: bool = True) -> dict[str, tuple[str, str]]:
    """Vrací {cesta: (stav, vydavatel)} – stav 'Valid', 'NotSigned', 'HashMismatch'…

    Podpisy se ověřují přímo funkcí Windows (milisekundy na soubor); PowerShell se použije
    jen pro soubory, u kterých přímé ověření selže."""
    result: dict[str, tuple[str, str]] = {}
    paths = [p for p in dict.fromkeys(paths) if p and os.path.isfile(p)]
    if not IS_WINDOWS or not paths:
        return result
    if native:
        from . import authenticode

        rest = []
        if authenticode.available():
            for p in paths:
                try:
                    result[os.path.normcase(os.path.abspath(p))] = authenticode.verify_file(p)
                except Exception:
                    rest.append(p)
        else:
            rest = paths
        paths_ps = rest
    else:
        paths_ps = paths
    _powershell_signatures(paths_ps, result)
    # Aplikace z Microsoft Store (MSIX) mají podpis u celého balíčku, ne u každého souboru.
    unsigned = [p for p in paths if result.get(os.path.normcase(os.path.abspath(p)), ("",))[0] in ("NotSigned", "")]
    if unsigned:
        result.update(match_packages(unsigned, list_packages()))
    return result


def _powershell_signatures(paths: list[str], result: dict) -> None:
    for i in range(0, len(paths), 300):
        chunk = paths[i:i + 300]
        arr = ",".join(ps_quote(p) for p in chunk)
        data = powershell_json(
            f"@(Get-AuthenticodeSignature -LiteralPath @({arr}) -ErrorAction SilentlyContinue | ForEach-Object {{ "
            "[pscustomobject]@{p=$_.Path; s=[string]$_.Status; "
            "n=$(if ($_.SignerCertificate) { $_.SignerCertificate.GetNameInfo('SimpleName', $false) } else { '' })} }) "
            "| ConvertTo-Json -Compress",
            timeout=180,
        )
        if isinstance(data, dict):
            data = [data]
        for item in data or []:
            result[os.path.normcase(item.get("p", ""))] = (item.get("s", ""), item.get("n", "") or "")


# ------------------------------------------------- balíčky MSIX (Microsoft Store)
TRUSTED_PACKAGE_KINDS = {"store": "Microsoft Store", "system": "Windows", "enterprise": "firemní balíček"}
_packages_cache: tuple[float, list[dict]] = (0.0, [])


def list_packages(max_age: float = 600.0) -> list[dict]:
    """Nainstalované balíčky aplikací: [{l: složka, k: druh podpisu, p: vydavatel, n: název, s: stav}]."""
    global _packages_cache
    import time

    if not IS_WINDOWS:
        return []
    if time.monotonic() - _packages_cache[0] < max_age and _packages_cache[1]:
        return _packages_cache[1]
    data = powershell_json(
        "@(Get-AppxPackage -PackageTypeFilter Main,Framework,Optional -ErrorAction SilentlyContinue | "
        "Where-Object { $_.InstallLocation } | ForEach-Object { [pscustomobject]@{l=$_.InstallLocation; "
        "k=[string]$_.SignatureKind; p=[string]$_.Publisher; n=[string]$_.Name; s=[string]$_.Status} }) "
        "| ConvertTo-Json -Compress",
        timeout=120,
    )
    if isinstance(data, dict):
        data = [data]
    packages = [d for d in data or [] if isinstance(d, dict) and d.get("l")]
    _packages_cache = (time.monotonic(), packages)
    return packages


def publisher_name(dn: str, package: str = "") -> str:
    """„CN=Microsoft Corporation, O=…“ → „Microsoft Corporation“; náhodné CN (GUID) → název balíčku."""
    parts = {}
    for piece in re.split(r",\s*(?=[A-Za-z]+=)", dn or ""):
        key, _, value = piece.partition("=")
        parts.setdefault(key.strip().upper(), value.strip().strip('"'))
    for key in ("O", "CN"):
        value = parts.get(key, "")
        if value and not re.fullmatch(r"[0-9A-Fa-f-]{20,}", value):
            return value
    return package.split(".")[-1] if package else ""


def match_packages(paths: list[str], packages: list[dict]) -> dict[str, tuple[str, str]]:
    """Soubory uvnitř důvěryhodně podepsaného balíčku → {cesta: ("Valid", „vydavatel (Microsoft Store)“)}."""
    roots = []
    for pkg in packages:
        kind = TRUSTED_PACKAGE_KINDS.get(str(pkg.get("k", "")).lower())
        status = str(pkg.get("s", "Ok")).lower()
        if not kind or status not in ("ok", ""):
            continue
        root = os.path.normcase(str(pkg["l"]).rstrip("\\/")) + os.sep
        roots.append((root, f"{publisher_name(str(pkg.get('p', '')), str(pkg.get('n', '')))} ({kind})".strip()))
    roots.sort(key=lambda r: len(r[0]), reverse=True)
    result = {}
    for path in paths:
        key = os.path.normcase(path)
        for root, label in roots:
            if key.startswith(root):
                result[key] = ("Valid", label.lstrip())
                break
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


# ---------------------------------------------------- oznámení o změnách registru
class RegistryWatcher:
    """Čeká na změnu klíčů v HKCU (RegNotifyChangeKeyValue) – místo neustálého dotazování.

    Musí se vytvořit i používat ve stejném vlákně (Windows ruší sledování při ukončení vlákna)."""

    KEY_NOTIFY = 0x0010
    KEY_WOW64_64KEY = 0x0100
    NOTIFY_FLAGS = 0x00000001 | 0x00000004  # REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET
    HKCU = 0x80000001
    HKLM = 0x80000002

    def __init__(self, subkeys: list):
        """`subkeys` = cesty v HKCU, nebo (hive, cesta[, podklíče]) – hive "HKLM"/"HKCU"; podklíče=False
        sleduje jen klíč samotný (ne celý strom pod ním)."""
        if not IS_WINDOWS:
            raise OSError("jen Windows")
        import ctypes
        from ctypes import wintypes

        self._ct = ctypes
        adv, k32 = ctypes.windll.advapi32, ctypes.windll.kernel32
        adv.RegOpenKeyExW.argtypes = [wintypes.HKEY, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                      ctypes.POINTER(wintypes.HKEY)]
        adv.RegNotifyChangeKeyValue.argtypes = [wintypes.HKEY, wintypes.BOOL, wintypes.DWORD, wintypes.HANDLE,
                                                wintypes.BOOL]
        adv.RegCloseKey.argtypes = [wintypes.HKEY]
        k32.CreateEventW.restype = wintypes.HANDLE
        k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
        k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        k32.ResetEvent.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        self._adv, self._k32 = adv, k32
        self._keys = []
        for item in subkeys:
            item = item if isinstance(item, tuple) else ("HKCU", item)
            hive, sub = item[0], item[1]
            tree = bool(item[2]) if len(item) > 2 else True
            root = self.HKLM if hive == "HKLM" else self.HKCU
            hkey = wintypes.HKEY()
            if adv.RegOpenKeyExW(wintypes.HKEY(root), sub, 0, self.KEY_NOTIFY | self.KEY_WOW64_64KEY,
                                 ctypes.byref(hkey)) == 0:
                self._keys.append((hkey, tree))
        if not self._keys:
            raise OSError("žádný klíč nelze sledovat")
        self._event = k32.CreateEventW(None, True, False, None)
        if not self._event:
            self.close()
            raise OSError("nelze vytvořit událost")
        self._arm()

    def _arm(self) -> None:
        self._k32.ResetEvent(self._event)
        for hkey, tree in self._keys:
            if self._adv.RegNotifyChangeKeyValue(hkey, tree, self.NOTIFY_FLAGS, self._event, True) != 0:
                raise OSError("RegNotifyChangeKeyValue selhalo")

    def wait(self, timeout: float) -> bool:
        """True = některý klíč se změnil (sledování se znovu nastaví), False = vypršel čas."""
        rc = self._k32.WaitForSingleObject(self._event, max(0, int(timeout * 1000)))
        if rc == 0:
            self._arm()
            return True
        if rc == 0x102:  # WAIT_TIMEOUT
            return False
        raise OSError(f"WaitForSingleObject: {rc}")

    def close(self) -> None:
        for hkey, _tree in self._keys:
            try:
                self._adv.RegCloseKey(hkey)
            except Exception:
                pass
        self._keys = []
        event = getattr(self, "_event", None)
        if event:
            self._k32.CloseHandle(event)
            self._event = None
