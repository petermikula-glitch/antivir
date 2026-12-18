"""Automatické aktualizace programu z GitHub Releases.

Postup: zjistí poslední vydání (API GitHubu), porovná verzi, stáhne instalátor,
ověří jeho SHA-256 (pole „digest“ assetu nebo soubor .sha256 ve vydání),
spustí ho tiše a program se ukončí. Instalátor po dokončení Antivir znovu spustí.

Soukromý repozitář vyžaduje token (fine-grained, jen čtení obsahu) – ukládá se
zašifrovaný přes DPAPI. Token se nikdy neposílá na jiný server než api.github.com
(urllib ho při přesměrování na úložiště souborů nepřenáší).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from . import __version__, winutil, net
from .config import IS_WINDOWS, data_dir

log = logging.getLogger(__name__)

API = "https://api.github.com"
CHECK_INTERVAL = 12 * 3600
INSTALLER_RE = re.compile(r"^Antivir-Setup-.*\.exe$", re.I)


class UpdateError(Exception):
    pass


@dataclass
class ReleaseInfo:
    tag: str
    version: tuple[int, ...]
    name: str
    notes: str
    url: str
    published: str
    asset_name: str
    asset_api_url: str
    asset_size: int
    asset_digest: str  # hex SHA-256 nebo ""
    sha_api_url: str  # API URL souboru .sha256 nebo ""

    @property
    def version_text(self) -> str:
        return ".".join(map(str, self.version))


def parse_version(text: str) -> tuple[int, ...] | None:
    m = re.match(r"^\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?\s*$", text or "")
    if not m:
        return None
    return tuple(int(g or 0) for g in m.groups())


def current_version() -> tuple[int, ...]:
    return parse_version(__version__) or (0, 0, 0)


def _headers(token: str = "", accept: str = "application/vnd.github+json") -> dict:
    return {"Accept": accept, "User-Agent": f"Antivir/{__version__}", "X-GitHub-Api-Version": "2022-11-28"}


def _request(url: str, token: str = "", accept: str = "application/vnd.github+json") -> urllib.request.Request:
    req = urllib.request.Request(url, headers=_headers(token, accept))
    if token:
        # Neredirektovaná hlavička: při přesměrování na úložiště souborů se token neodešle.
        req.add_unredirected_header("Authorization", f"Bearer {token}")
    return req


def _get_json(url: str, token: str = "", opener=net.urlopen):
    try:
        with opener(_request(url, token), timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise UpdateError("Vydání nenalezeno. U soukromého repozitáře je potřeba zadat token GitHubu "
                              "(Nastavení → Aktualizace programu).") from exc
        if exc.code in (401, 403):
            raise UpdateError(f"GitHub odmítl přístup ({exc.code}) – zkontrolujte token nebo to zkuste později.") from exc
        raise UpdateError(f"Chyba GitHubu: HTTP {exc.code}") from exc
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise UpdateError(f"Nelze se spojit s GitHubem: {exc}") from exc


def release_from_json(data: dict) -> ReleaseInfo | None:
    """Vytvoří ReleaseInfo z odpovědi API; None, pokud vydání nemá instalátor nebo platnou verzi."""
    if not isinstance(data, dict) or data.get("draft"):
        return None
    version = parse_version(data.get("tag_name", ""))
    if version is None:
        return None
    assets = data.get("assets") or []
    installer = next((a for a in assets if INSTALLER_RE.match(a.get("name", ""))), None)
    if installer is None:
        return None
    sha_asset = next((a for a in assets if a.get("name", "").lower() == installer["name"].lower() + ".sha256"), None)
    digest = installer.get("digest") or ""
    digest = digest.split(":", 1)[1].lower() if digest.lower().startswith("sha256:") else ""
    return ReleaseInfo(
        tag=data.get("tag_name", ""), version=version, name=data.get("name") or data.get("tag_name", ""),
        notes=data.get("body") or "", url=data.get("html_url", ""), published=data.get("published_at") or "",
        asset_name=installer["name"], asset_api_url=installer.get("url", ""), asset_size=int(installer.get("size") or 0),
        asset_digest=digest, sha_api_url=(sha_asset or {}).get("url", ""),
    )


def latest_release(repo: str, token: str = "", prerelease: bool = False, opener=net.urlopen) -> ReleaseInfo | None:
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo or ""):
        raise UpdateError("Neplatný repozitář (očekává se vlastník/název).")
    if prerelease:
        items = _get_json(f"{API}/repos/{repo}/releases?per_page=10", token, opener) or []
        candidates = [r for r in (release_from_json(i) for i in items) if r]
        return max(candidates, key=lambda r: r.version, default=None)
    try:
        return release_from_json(_get_json(f"{API}/repos/{repo}/releases/latest", token, opener))
    except UpdateError as exc:
        if "nenalezeno" in str(exc) and token:
            return None  # repozitář je dostupný, jen zatím nemá vydání
        raise


def is_newer(info: ReleaseInfo | None, skipped: str = "") -> bool:
    if info is None or info.version <= current_version():
        return False
    return not (skipped and parse_version(skipped) == info.version)


def parse_sha256_file(text: str) -> str:
    m = re.search(r"\b([0-9a-fA-F]{64})\b", text or "")
    return m.group(1).lower() if m else ""


def download(info: ReleaseInfo, token: str = "", progress: Callable[[str], None] | None = None,
             opener=net.urlopen) -> Path:
    """Stáhne instalátor do data_dir/updates a ověří SHA-256. Vrací cestu k souboru."""
    expected = info.asset_digest
    if not expected and info.sha_api_url:
        with opener(_request(info.sha_api_url, token, "application/octet-stream"), timeout=30) as resp:
            expected = parse_sha256_file(resp.read(4096).decode("utf-8", "ignore"))
    if not expected:
        raise UpdateError("Vydání neobsahuje kontrolní součet SHA-256 – aktualizace z bezpečnostních důvodů zrušena.")
    folder = data_dir() / "updates"
    folder.mkdir(parents=True, exist_ok=True)
    for old in folder.glob("*.exe"):
        try:
            old.unlink()
        except OSError:
            pass
    dest = folder / os.path.basename(info.asset_name)
    part = dest.with_suffix(".part")
    h = hashlib.sha256()
    try:
        with opener(_request(info.asset_api_url, token, "application/octet-stream"), timeout=60) as resp, \
                open(part, "wb") as out:
            done, last = 0, 0.0
            while True:
                chunk = resp.read(256 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                h.update(chunk)
                done += len(chunk)
                if progress and time.monotonic() - last > 0.3:
                    last = time.monotonic()
                    total = f" z {info.asset_size / 1048576:.1f} MB" if info.asset_size else ""
                    progress(f"Stahuji aktualizaci… {done / 1048576:.1f} MB{total}")
    except (urllib.error.URLError, OSError) as exc:
        part.unlink(missing_ok=True)
        raise UpdateError(f"Stažení selhalo: {exc}") from exc
    if h.hexdigest() != expected:
        part.unlink(missing_ok=True)
        raise UpdateError("Kontrolní součet staženého instalátoru nesouhlasí – soubor byl smazán.")
    os.replace(part, dest)
    log.info("Aktualizace %s stažena a ověřena (%s)", info.tag, expected)
    return dest


def is_installed_copy() -> bool:
    """True, pokud program běží z instalace (ne ze zdrojových kódů nebo přenosné verze)."""
    if not getattr(sys, "frozen", False):
        return False
    folder = Path(sys.executable).parent
    return any(folder.glob("unins*.exe"))


RESULT_FILE = "update-result.json"
MUTEX = "Local\\AntivirSingleInstance"
CREATE_BREAKAWAY_FROM_JOB = 0x01000000

# Pomocný skript instalace. Běží odděleně od Antiviru: počká, až Antivir skončí (když ne, ukončí ho –
# instalátor by se jinak kvůli běžícímu programu tiše přerušil), spustí tichou instalaci, zapíše výsledek
# do update-result.json (Antivir ho po startu ohlásí) a když instalace selže, spustí původní verzi,
# aby počítač nezůstal bez ochrany.
INSTALL_SCRIPT = r"""
$ErrorActionPreference = 'Continue'
$pidToWait = __PID__
$installer = __INSTALLER__
$installLog = __LOG__
$resultFile = __RESULT__
$appExe = __APPEXE__
$version = __VERSION__
function Save-Result($code, $message) {
    $data = @{ version = $version; exit_code = $code; error = $message; time = [DateTimeOffset]::Now.ToUnixTimeSeconds() }
    [IO.File]::WriteAllText($resultFile, ($data | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false))
}
try {
    Wait-Process -Id $pidToWait -Timeout 60 -ErrorAction SilentlyContinue
    if (Get-Process -Id $pidToWait -ErrorAction SilentlyContinue) { Stop-Process -Id $pidToWait -Force -ErrorAction SilentlyContinue }
    # Dokud drží zámek jediné instance (AppMutex instalátoru) jiný proces Antiviru, instalace by se přerušila.
    for ($i = 0; $i -lt 30; $i++) {
        $m = $null
        if (-not [Threading.Mutex]::TryOpenExisting('__MUTEX__', [ref]$m)) { break }
        $m.Dispose(); Start-Sleep -Seconds 1
    }
    # Instalátor se rozbalí do složky s aktualizacemi (ne do %TEMP%): tu má Antivir ve zpřísněném
    # Defenderu povolenou, jinak by pravidlo „neznámé a nové programy“ rozbalenou část zablokovalo.
    $tmpDir = Join-Path (Split-Path -Parent $installer) 'tmp'
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
    $env:TMP = $tmpDir; $env:TEMP = $tmpDir
    # Zástupce na ploše se nepřepisuje: řízený přístup ke složkám by zápis na plochu zablokoval.
    $p = Start-Process -FilePath $installer -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/CLOSEAPPLICATIONS', '/MERGETASKS="!desktopicon"', ('/LOG="' + $installLog + '"')) -PassThru
    $null = $p.Handle  # bez otevřeného handle by ExitCode zůstal prázdný
    # WaitForExit, ne Start-Process -Wait: to by čekalo i na Antivir, který instalátor na konci spustí.
    $p.WaitForExit()
    Save-Result $p.ExitCode ''
    if ($p.ExitCode -ne 0) { Start-Process -FilePath $appExe -ArgumentList '--minimized' }
} catch {
    Save-Result -1 ($_.Exception.Message)
    Start-Process -FilePath $appExe -ArgumentList '--minimized'
}
"""

INNO_EXIT_CODES = {
    1: "instalátor se nepodařilo spustit", 2: "instalace byla zrušena (Antivir ještě běžel)",
    3: "chyba při přípravě instalace", 4: "chyba během instalace", 5: "instalace byla přerušena",
    6: "instalátor byl ukončen jiným programem", 7: "instalaci nelze dokončit (soubory jsou používány)",
    8: "je potřeba restartovat počítač", -1: "instalátor nešlo spustit (zablokoval ho Windows nebo antivir)",
}


def install_script(installer: Path, pid: int, app_exe: str, version: str) -> str:
    from .winutil import ps_quote

    folder = data_dir()
    return (INSTALL_SCRIPT.replace("__PID__", str(int(pid)))
            .replace("__INSTALLER__", ps_quote(str(installer)))
            .replace("__LOG__", ps_quote(str(folder / "update-install.log")))
            .replace("__RESULT__", ps_quote(str(folder / RESULT_FILE)))
            .replace("__APPEXE__", ps_quote(app_exe))
            .replace("__VERSION__", ps_quote(version))
            .replace("__MUTEX__", MUTEX))


def launch_installer(path: Path, version: str = "") -> None:
    """Spustí oddělený pomocný skript, který počká na ukončení Antiviru a nainstaluje aktualizaci."""
    if not IS_WINDOWS:
        raise UpdateError("Instalace aktualizace je možná jen ve Windows.")
    script = path.parent / "install-update.ps1"
    # UTF-8 s BOM: Windows PowerShell 5.1 jinak čte skript v kódování ANSI (diakritika v cestě k profilu).
    script.write_text(install_script(path, os.getpid(), sys.executable, version), encoding="utf-8-sig")
    (data_dir() / RESULT_FILE).unlink(missing_ok=True)
    cmd = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
           "-WindowStyle", "Hidden", "-File", str(script)]
    flags = winutil.NO_WINDOW | getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    try:
        # Mimo úlohu (job) procesu Antiviru: když ho spustila hlídací naplánovaná úloha, Windows by po jeho
        # ukončení ukončil i pomocný skript a instalace by se vůbec nespustila.
        subprocess.Popen(cmd, creationflags=flags | CREATE_BREAKAWAY_FROM_JOB, close_fds=True)
    except OSError:
        subprocess.Popen(cmd, creationflags=flags, close_fds=True)
    log.info("Spuštěna instalace aktualizace: %s", path)


def take_install_result() -> dict | None:
    """Výsledek poslední instalace aktualizace (jednorázově – soubor se pak smaže)."""
    path = data_dir() / RESULT_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    path.unlink(missing_ok=True)
    return data if isinstance(data, dict) else None


def describe_install_result(data: dict) -> tuple[bool, str]:
    """(úspěch, text) pro oznámení po startu."""
    version = str(data.get("version") or "")
    try:
        code = int(data.get("exit_code"))
    except (TypeError, ValueError):
        code = -1
    target = parse_version(version)
    if code == 0 and (target is None or current_version() >= target):
        return True, f"Antivir byl aktualizován na verzi {__version__}."
    reason = INNO_EXIT_CODES.get(code, f"kód {code}")
    if code == 0:
        reason = "instalace proběhla, ale verze se nezměnila"
    detail = f" ({data['error']})" if data.get("error") else ""
    return False, (f"Aktualizace na verzi {version or '?'} se nezdařila: {reason}{detail}. Stáhněte instalátor "
                   "ze stránky vydání a spusťte ho ručně – nastavení i karanténa zůstanou zachované.")


def check_due(last_check: float | None, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    return not last_check or now - float(last_check) >= CHECK_INTERVAL
