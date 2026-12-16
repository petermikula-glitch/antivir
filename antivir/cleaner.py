"""Čištění PC: nepotřebné soubory, soukromí v prohlížečích, velké a duplicitní soubory,
odinstalace programů, rozbití zástupci a stav disků.

Bezpečnost: maže se jen uvnitř známých složek s mezipamětí a dočasnými soubory,
nikdy se nenásledují symbolické odkazy, zamčené soubory se přeskočí a velké nebo
duplicitní soubory se mažou do Koše.
"""

from __future__ import annotations

import glob
import hashlib
import logging
import os
import re
import stat
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from . import winutil
from .config import IS_WINDOWS

log = logging.getLogger(__name__)

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None

CHROMIUM = [
    ("chrome", "Google Chrome", r"%LOCALAPPDATA%\Google\Chrome\User Data", "chrome.exe"),
    ("edge", "Microsoft Edge", r"%LOCALAPPDATA%\Microsoft\Edge\User Data", "msedge.exe"),
    ("brave", "Brave", r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data", "brave.exe"),
    ("vivaldi", "Vivaldi", r"%LOCALAPPDATA%\Vivaldi\User Data", "vivaldi.exe"),
    ("opera", "Opera", r"%APPDATA%\Opera Software\Opera Stable", "opera.exe"),
    ("operagx", "Opera GX", r"%APPDATA%\Opera Software\Opera GX Stable", "opera.exe"),
]
CHROMIUM_CACHE = ["Cache", "Code Cache", "GPUCache", r"Service Worker\CacheStorage", r"Service Worker\ScriptCache"]
CHROMIUM_HISTORY = ["History", "History-journal", "Visited Links", "Top Sites", "Top Sites-journal",
                    "Network Action Predictor", "Shortcuts"]
CHROMIUM_COOKIES = [r"Network\Cookies", r"Network\Cookies-journal", "Cookies", "Cookies-journal"]


@dataclass
class JunkCategory:
    id: str
    name: str
    description: str
    patterns: list[str]
    admin: bool = False
    default: bool = True
    min_age_hours: float = 0
    processes: tuple[str, ...] = ()
    special: str | None = None
    group: str = "Systém"


@dataclass
class JunkResult:
    category: JunkCategory
    size: int = 0
    files: list[str] = field(default_factory=list)
    roots: list[str] = field(default_factory=list)
    running: list[str] = field(default_factory=list)
    estimate: bool = False


def _sep(p: str) -> str:
    return p.replace("\\", os.sep) if os.sep != "\\" else p


def _profiles(base: str) -> list[str]:
    """Profily prohlížeče Chromium (Default, Profile 1…); Opera má profil přímo v základní složce.
    `base` je již escapovaný vzor pro glob."""
    if "Opera" in base:
        return glob.glob(base)
    return [p for p in glob.glob(os.path.join(base, "*")) if os.path.basename(p) in ("Default", "Guest Profile")
            or os.path.basename(p).startswith("Profile ")]


def categories() -> list[JunkCategory]:
    cats = [
        JunkCategory("temp_user", "Dočasné soubory", "Dočasné soubory programů (starší než 1 den).",
                     [r"%TEMP%"], min_age_hours=24),
        JunkCategory("temp_windows", "Dočasné soubory Windows", "Složka Windows\\Temp (vyžaduje oprávnění správce).",
                     [r"%SystemRoot%\Temp"], admin=True, min_age_hours=24),
        JunkCategory("thumbs", "Mezipaměť náhledů", "Náhledy obrázků v Průzkumníku – vytvoří se znovu.",
                     [r"%LOCALAPPDATA%\Microsoft\Windows\Explorer\thumbcache_*.db"], processes=()),
        JunkCategory("crash_user", "Výpisy chyb programů", "Záznamy o pádech aplikací a hlášení chyb.",
                     [r"%LOCALAPPDATA%\CrashDumps", r"%LOCALAPPDATA%\Microsoft\Windows\WER\ReportArchive",
                      r"%LOCALAPPDATA%\Microsoft\Windows\WER\ReportQueue"]),
        JunkCategory("crash_system", "Výpisy chyb systému", "Výpisy paměti po pádech Windows (vyžaduje oprávnění správce).",
                     [r"%SystemRoot%\Minidump", r"%SystemRoot%\MEMORY.DMP",
                      r"%ProgramData%\Microsoft\Windows\WER\ReportArchive",
                      r"%ProgramData%\Microsoft\Windows\WER\ReportQueue"], admin=True),
        JunkCategory("wu_cache", "Stažené aktualizace Windows",
                     "Již nainstalované aktualizace (vyžaduje oprávnění správce).",
                     [r"%SystemRoot%\SoftwareDistribution\Download"], admin=True, min_age_hours=72),
        JunkCategory("delivery_opt", "Optimalizace doručení",
                     "Mezipaměť pro sdílení aktualizací (vyžaduje oprávnění správce).",
                     [r"%SystemRoot%\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache"],
                     admin=True, special="delivery_optimization"),
        JunkCategory("shaders", "Mezipaměť grafických shaderů", "DirectX, NVIDIA a AMD – vytvoří se znovu.",
                     [r"%LOCALAPPDATA%\D3DSCache", r"%LOCALAPPDATA%\NVIDIA\DXCache", r"%LOCALAPPDATA%\NVIDIA\GLCache",
                      r"%LOCALAPPDATA%\AMD\DxCache", r"%LOCALAPPDATA%\AMD\DxcCache"]),
        JunkCategory("apps_cache", "Mezipaměť aplikací", "Microsoft Teams (klasický), Discord, Spotify, Steam.",
                     [r"%APPDATA%\Microsoft\Teams\Cache", r"%APPDATA%\Microsoft\Teams\Code Cache",
                      r"%APPDATA%\Microsoft\Teams\GPUCache", r"%APPDATA%\discord\Cache", r"%APPDATA%\discord\Code Cache",
                      r"%APPDATA%\discord\GPUCache", r"%LOCALAPPDATA%\Spotify\Data", r"%LOCALAPPDATA%\Steam\htmlcache"],
                     processes=("teams.exe", "discord.exe", "spotify.exe", "steam.exe"), group="Aplikace"),
        JunkCategory("recycle", "Koš", "Vysypání Koše – smazané soubory už nepůjde obnovit.", [],
                     default=False, special="recyclebin"),
        JunkCategory("recent", "Seznam naposledy otevřených souborů", "Historie dokumentů v nabídce Start a Průzkumníku.",
                     [r"%APPDATA%\Microsoft\Windows\Recent\*.lnk"], default=False, group="Soukromí"),
    ]
    for key, name, base, proc in CHROMIUM:
        cats.append(JunkCategory(f"{key}_cache", f"{name} – mezipaměť", "Uložené kopie webových stránek.",
                                 [base + "\\{profile}\\" + c for c in CHROMIUM_CACHE] +
                                 ([] if "Opera" not in base else [base.replace("%APPDATA%", "%LOCALAPPDATA%") + r"\Cache"]),
                                 processes=(proc,), group="Prohlížeče"))
        cats.append(JunkCategory(f"{key}_history", f"{name} – historie prohlížení",
                                 "Navštívené stránky (záložky a hesla zůstanou).",
                                 [base + "\\{profile}\\" + c for c in CHROMIUM_HISTORY],
                                 default=False, processes=(proc,), group="Soukromí"))
        cats.append(JunkCategory(f"{key}_cookies", f"{name} – cookies",
                                 "Soubory cookies – odhlásí vás ze všech webů!",
                                 [base + "\\{profile}\\" + c for c in CHROMIUM_COOKIES],
                                 default=False, processes=(proc,), group="Soukromí"))
    cats.append(JunkCategory("firefox_cache", "Firefox – mezipaměť", "Uložené kopie webových stránek.",
                             [r"%LOCALAPPDATA%\Mozilla\Firefox\Profiles\*\cache2",
                              r"%LOCALAPPDATA%\Mozilla\Firefox\Profiles\*\startupCache"],
                             processes=("firefox.exe",), group="Prohlížeče"))
    cats.append(JunkCategory("firefox_cookies", "Firefox – cookies", "Soubory cookies – odhlásí vás ze všech webů!",
                             [r"%APPDATA%\Mozilla\Firefox\Profiles\*\cookies.sqlite"],
                             default=False, processes=("firefox.exe",), group="Soukromí"))
    return cats


def _expand(pattern: str) -> list[str]:
    """Rozbalí %PROMĚNNÉ%, {profile} a zástupné znaky na existující cesty."""
    names = re.findall(r"%([^%]+)%", pattern)
    if any(not os.environ.get(v) for v in names):
        return []
    # Hodnoty proměnných jsou doslovné cesty – znaky jako [ ] v nich nesmí fungovat jako zástupné.
    expanded = _sep(re.sub(r"%([^%]+)%", lambda m: glob.escape(os.environ[m.group(1)]), pattern))
    if "{profile}" in expanded:
        base, rest = expanded.split("{profile}", 1)
        base = base.rstrip(os.sep)
        results = []
        for prof in _profiles(base):
            results += glob.glob(glob.escape(prof) + rest)
        return results
    return glob.glob(expanded)


def _iter_files(root: str):
    """Soubory uvnitř root (bez následování odkazů)."""
    try:
        st = os.lstat(root)
    except OSError:
        return
    if stat.S_ISLNK(st.st_mode):
        return
    if stat.S_ISREG(st.st_mode):
        yield root, st
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=lambda e: None):
        dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))
                       and not _is_reparse(os.path.join(dirpath, d))]
        for name in filenames:
            full = os.path.join(dirpath, name)
            try:
                fst = os.lstat(full)
            except OSError:
                continue
            if stat.S_ISREG(fst.st_mode):
                yield full, fst


def _is_reparse(path: str) -> bool:
    if not IS_WINDOWS:
        return False
    try:
        return bool(os.lstat(path).st_file_attributes & 0x400)  # FILE_ATTRIBUTE_REPARSE_POINT
    except (OSError, AttributeError):
        return False


def running_processes() -> set[str]:
    if psutil is None:
        return set()
    names = set()
    for p in psutil.process_iter(["name"]):
        if p.info.get("name"):
            names.add(p.info["name"].lower())
    return names


def recycle_bin_info() -> tuple[int, int]:
    """(velikost v bajtech, počet položek) Koše."""
    if not IS_WINDOWS:
        return 0, 0
    import ctypes

    class SHQUERYRBINFO(ctypes.Structure):
        _fields_ = [("cbSize", ctypes.c_ulong), ("i64Size", ctypes.c_longlong), ("i64NumItems", ctypes.c_longlong)]

    info = SHQUERYRBINFO()
    info.cbSize = ctypes.sizeof(info)
    if ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(info)) != 0:
        return 0, 0
    return int(info.i64Size), int(info.i64NumItems)


def empty_recycle_bin() -> bool:
    if not IS_WINDOWS:
        return False
    import ctypes

    return ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 0x1 | 0x2 | 0x4) in (0, -2147418113)


def analyze(cats: list[JunkCategory] | None = None, progress: Callable[[str], None] | None = None,
            cancel: threading.Event | None = None) -> list[JunkResult]:
    cats = cats if cats is not None else categories()
    running = running_processes()
    now = time.time()
    results = []
    for cat in cats:
        if cancel is not None and cancel.is_set():
            break
        if progress:
            progress(cat.name)
        res = JunkResult(cat, estimate=cat.admin)
        res.running = [p for p in cat.processes if p.lower() in running]
        if cat.special == "recyclebin":
            res.size, _ = recycle_bin_info()
            if res.size or IS_WINDOWS:
                results.append(res)
            continue
        roots = []
        for pattern in cat.patterns:
            roots += _expand(pattern)
        if not roots:
            continue
        res.roots = roots
        for root in roots:
            for path, st in _iter_files(root):
                if cat.min_age_hours and now - st.st_mtime < cat.min_age_hours * 3600:
                    continue
                res.files.append(path)
                res.size += st.st_size
        results.append(res)
    return results


def _inside(path: str, roots: list[str]) -> bool:
    real = os.path.normcase(os.path.realpath(path))
    for r in roots:
        rr = os.path.normcase(os.path.realpath(r))
        if real == rr or real.startswith(rr.rstrip(os.sep) + os.sep):
            return True
    return False


def clean(results: list[JunkResult], progress: Callable[[str], None] | None = None) -> tuple[int, int, list[str]]:
    """Smaže soubory vybraných kategorií. Vrací (uvolněno bajtů, smazáno souborů, poznámky)."""
    freed = deleted = 0
    notes: list[str] = []
    admin_scripts: list[str] = []
    for res in results:
        cat = res.category
        if progress:
            progress(cat.name)
        if cat.special == "recyclebin":
            if empty_recycle_bin():
                freed += res.size
            continue
        if cat.admin:
            admin_scripts += _admin_script(cat, res)
            continue
        for path in res.files:
            if not _inside(path, res.roots):
                continue
            try:
                size = os.lstat(path).st_size
                os.remove(path)
                freed += size
                deleted += 1
            except OSError:
                continue  # soubor je používán
        for root in res.roots:
            if os.path.isdir(root):
                _remove_empty_dirs(root)
        if res.running:
            notes.append(f"{cat.name}: část souborů je používána (běží {', '.join(res.running)})")
    if admin_scripts:
        ok = winutil.run_elevated_powershell("$ErrorActionPreference = 'SilentlyContinue'\n" + "\n".join(admin_scripts),
                                             timeout=1800)
        if ok:
            freed += sum(r.size for r in results if r.category.admin)
        else:
            notes.append("Systémové položky se nevyčistily (oprávnění správce nebylo uděleno).")
    log.info("Čištění: uvolněno %.1f MB, smazáno %d souborů", freed / 1024 / 1024, deleted)
    return freed, deleted, notes


def _admin_script(cat: JunkCategory, res: JunkResult) -> list[str]:
    if cat.special == "delivery_optimization":
        return ["Delete-DeliveryOptimizationCache -Force"]
    lines = []
    for pattern in cat.patterns:
        path = os.path.expandvars(pattern)
        age = f" | Where-Object {{ $_.LastWriteTime -lt (Get-Date).AddHours(-{cat.min_age_hours}) }}" if cat.min_age_hours else ""
        if any(ch in os.path.basename(path) for ch in "*?") or path.lower().endswith(".dmp"):
            lines.append(f"Get-ChildItem -Path {winutil.ps_quote(path)} -Force -File{age} | Remove-Item -Force")
        else:
            lines.append(f"if (Test-Path -LiteralPath {winutil.ps_quote(path)}) {{ Get-ChildItem -LiteralPath "
                         f"{winutil.ps_quote(path)} -Recurse -Force -File -Attributes !ReparsePoint{age} | "
                         "Remove-Item -Force }")
    return lines


def _remove_empty_dirs(root: str) -> None:
    for dirpath, dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        if dirpath == root:
            continue
        try:
            os.rmdir(dirpath)
        except OSError:
            pass


# ------------------------------------------------------- velké a duplicitní
SKIP_DIRS = {"appdata", "windows", "$recycle.bin", "system volume information", "program files",
             "program files (x86)", "programdata", "node_modules", ".git"}


def _walk_user_files(root: str, cancel: threading.Event | None):
    for dirpath, dirnames, filenames in os.walk(root, onerror=lambda e: None):
        if cancel is not None and cancel.is_set():
            return
        dirnames[:] = [d for d in dirnames if d.lower() not in SKIP_DIRS and not d.startswith(".")
                       and not os.path.islink(os.path.join(dirpath, d))]
        for name in filenames:
            full = os.path.join(dirpath, name)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                yield full, st


def find_large_files(root: str, min_mb: int = 200, limit: int = 300,
                     cancel: threading.Event | None = None) -> list[tuple[str, int, float]]:
    found = [(p, st.st_size, st.st_mtime) for p, st in _walk_user_files(root, cancel)
             if st.st_size >= min_mb * 1024 * 1024]
    found.sort(key=lambda x: x[1], reverse=True)
    return found[:limit]


def _hash(path: str, limit: int | None = None) -> str | None:
    h = hashlib.blake2b(digest_size=20)
    try:
        with open(path, "rb") as fh:
            if limit:
                h.update(fh.read(limit))
            else:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def find_duplicates(root: str, min_size: int = 1024 * 1024, cancel: threading.Event | None = None,
                    progress: Callable[[str], None] | None = None) -> list[tuple[int, list[str]]]:
    """Skupiny stejných souborů [(velikost, [cesty])], největší úspora první."""
    by_size: dict[int, list[str]] = {}
    for p, st in _walk_user_files(root, cancel):
        if st.st_size >= min_size:
            by_size.setdefault(st.st_size, []).append(p)
    groups = []
    for size, paths in by_size.items():
        if len(paths) < 2:
            continue
        if cancel is not None and cancel.is_set():
            break
        partial: dict[str, list[str]] = {}
        for p in paths:
            key = _hash(p, 65536)
            if key:
                partial.setdefault(key, []).append(p)
        for cand in partial.values():
            if len(cand) < 2:
                continue
            full: dict[str, list[str]] = {}
            for p in cand:
                if progress:
                    progress(p)
                key = _hash(p)
                if key:
                    full.setdefault(key, []).append(p)
            groups += [(size, sorted(g)) for g in full.values() if len(g) > 1]
    groups.sort(key=lambda g: g[0] * (len(g[1]) - 1), reverse=True)
    return groups


def to_recycle_bin(paths: list[str]) -> tuple[int, list[str]]:
    from send2trash import send2trash

    done, errors = 0, []
    for p in paths:
        try:
            send2trash(p)
            done += 1
        except Exception as exc:
            errors.append(f"{p}: {exc}")
    return done, errors


# ----------------------------------------------------------------- programy
UNINSTALL_KEYS = [
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
]
# Známé nechtěné programy (adware, „optimalizátory“, falešné antiviry, únosci prohlížeče).
PUP_PATTERNS = [
    "onelaunch", "wave browser", "shift browser", "webdiscover", "segurazo", "bytefence", "restoro", "reimage",
    "pc app store", "search protect", "conduit", "ask toolbar", "mypc backup", "driver booster", "driver support",
    "driver updater", "pc accelerate", "pc optimizer", "advanced systemcare", "systweak", "advanced system optimizer",
    "outbyte", "auslogics", "iobit", "slimware", "wise care", "total av", "totalav", "shield antivirus",
    "hola vpn", "hola browser", "baidu", "yandex", "mail.ru", "360 total security", "chromium (",
    "avast secure browser", "avg secure browser", "ccleaner browser", "norton secure browser", "opera gx",
    "mcafee webadvisor", "mcafee security scan", "norton security scan", "candy crush", "solitaire collection",
    "booking.com", "expressvpn installer", "web companion", "lavasoft", "adaware", "pdf creator", "pdfforge",
    "torch browser", "browser assistant", "manual finder", "easy pdf combine", "pdfspark", "pdf converter pro",
]
PUP_REASON = "známý nechtěný nebo zbytečný program"


@dataclass
class InstalledProgram:
    name: str
    publisher: str
    version: str
    install_date: str
    size_mb: float
    uninstall: str
    key: str
    pup: bool = False


def list_programs() -> list[InstalledProgram]:
    if not IS_WINDOWS:
        return []
    import winreg

    progs: dict[str, InstalledProgram] = {}
    for hive_name, path in UNINSTALL_KEYS:
        hive = winreg.HKEY_LOCAL_MACHINE if hive_name == "HKLM" else winreg.HKEY_CURRENT_USER
        try:
            root = winreg.OpenKey(hive, path)
        except OSError:
            continue
        with root:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(root, sub) as k:
                        def val(name, default=""):
                            try:
                                return winreg.QueryValueEx(k, name)[0]
                            except OSError:
                                return default

                        name = str(val("DisplayName") or "").strip()
                        if not name or val("SystemComponent", 0) == 1 or val("ParentKeyName"):
                            continue
                        uninstall = str(val("UninstallString") or "")
                        if not uninstall:
                            continue
                        date = str(val("InstallDate") or "")
                        if re.fullmatch(r"\d{8}", date):
                            date = f"{date[6:8]}.{date[4:6]}.{date[0:4]}"
                        size = val("EstimatedSize", 0)
                        prog = InstalledProgram(
                            name, str(val("Publisher") or ""), str(val("DisplayVersion") or ""), date,
                            round((size if isinstance(size, int) else 0) / 1024, 1), uninstall,
                            f"{hive_name}\\{path}\\{sub}")
                        prog.pup = is_pup(name)
                        progs.setdefault(name.lower(), prog)
                except OSError:
                    continue
    return sorted(progs.values(), key=lambda p: (not p.pup, p.name.lower()))


def is_pup(name: str) -> bool:
    low = name.lower()
    return any(p in low for p in PUP_PATTERNS)


def uninstall(prog: InstalledProgram) -> subprocess.Popen | None:
    """Spustí odinstalační program (uživatel vidí jeho okno)."""
    cmd = prog.uninstall.strip()
    m = re.match(r'(?i)^"?msiexec(\.exe)?"?\s+/[ix]\s*(\{[0-9a-f-]+\})', cmd)
    if m:
        cmd = f"msiexec.exe /x {m.group(2)}"
    try:
        return subprocess.Popen(cmd, shell=True)
    except OSError as exc:
        log.error("Odinstalace %s selhala: %s", prog.name, exc)
        return None


# ----------------------------------------------------------- rozbití zástupci
def shortcut_folders() -> list[str]:
    env = os.environ.get
    folders = [os.path.join(os.path.expanduser("~"), "Desktop")]
    if env("PUBLIC"):
        folders.append(os.path.join(env("PUBLIC"), "Desktop"))
    if env("APPDATA"):
        folders.append(os.path.join(env("APPDATA"), "Microsoft", "Windows", "Start Menu"))
    if env("ProgramData"):
        folders.append(os.path.join(env("ProgramData"), "Microsoft", "Windows", "Start Menu"))
    return [f for f in folders if os.path.isdir(f)]


def resolve_shortcuts(paths: list[str]) -> dict[str, str]:
    if not IS_WINDOWS or not paths:
        return {}
    arr = ",".join(winutil.ps_quote(p) for p in paths)
    data = winutil.powershell_json(
        f"$sh = New-Object -ComObject WScript.Shell; @(@({arr}) | ForEach-Object {{ "
        "[pscustomobject]@{ p = $_; t = $sh.CreateShortcut($_).TargetPath } }) | ConvertTo-Json -Compress",
        timeout=120)
    if isinstance(data, dict):
        data = [data]
    return {d["p"]: d.get("t") or "" for d in (data or []) if isinstance(d, dict)}


def is_broken_target(target: str) -> bool:
    """Cíl na místním disku, který neexistuje (síťové cesty a speciální cíle se nekontrolují)."""
    if not target or not re.match(r"^[A-Za-z]:\\", target):
        return False
    if not os.path.exists(target[:3]):
        return False  # odpojený disk (např. USB) – nepovažujeme za rozbitý
    return not os.path.exists(target)


def find_broken_shortcuts() -> list[tuple[str, str]]:
    links = []
    for folder in shortcut_folders():
        for dirpath, _, files in os.walk(folder):
            links += [os.path.join(dirpath, f) for f in files if f.lower().endswith(".lnk")]
    targets = resolve_shortcuts(links)
    return [(link, t) for link, t in targets.items() if is_broken_target(t)]


# ---------------------------------------------------------------- stav disků
DISK_SCRIPT = r"""
$r = @{ disks = @(); volumes = @() }
try { $r.disks = @(Get-PhysicalDisk -ErrorAction Stop | ForEach-Object { @{ name = [string]$_.FriendlyName;
  media = [string]$_.MediaType; health = [string]$_.HealthStatus; op = [string]($_.OperationalStatus -join ', ');
  size = [int64]$_.Size } }) } catch {}
try { $r.volumes = @(Get-Volume -ErrorAction Stop | Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Fixed' } |
  ForEach-Object { @{ letter = [string]$_.DriveLetter; label = [string]$_.FileSystemLabel;
  size = [int64]$_.Size; free = [int64]$_.SizeRemaining; health = [string]$_.HealthStatus } }) } catch {}
$r | ConvertTo-Json -Depth 3 -Compress
"""


def disk_health() -> dict:
    if not IS_WINDOWS:
        return {"disks": [], "volumes": []}
    data = winutil.powershell_json(DISK_SCRIPT, timeout=60) or {}
    for key in ("disks", "volumes"):
        v = data.get(key) or []
        data[key] = [v] if isinstance(v, dict) else v
    return data


def human_size(n: float) -> str:
    for unit in ("B", "kB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit in ("B", "kB") else f"{n:.1f} {unit}".replace(".", ",")
        n /= 1024
    return str(n)
