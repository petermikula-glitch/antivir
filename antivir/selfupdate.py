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

from . import __version__, net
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


PENDING_FILE = "update-pending.json"
INSTALL_LOG = "update-install.log"
CREATE_BREAKAWAY_FROM_JOB = 0x01000000
PENDING_WAIT = 15 * 60
START_CHECK = 2.5  # s: instalátor, který hned skončí, se nespustil  # do té doby se nedokončená instalace nepovažuje za neúspěšnou


def installer_command(installer: Path, log_path: Path) -> str:
    """Příkazový řádek tiché instalace. Skládá se ručně: Inno Setup nerozumí uvozovkám zapsaným jako \\".

    Instalátor sám počká, až se Antivir ukončí (viz [Code] v antivir.iss), a po instalaci ho spustí.
    Zástupce na ploše nepřepisuje – řízený přístup ke složkám by zápis na plochu zablokoval."""
    return (f'"{installer}" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS /FORCECLOSEAPPLICATIONS '
            f'/MERGETASKS="!desktopicon" /LOG="{log_path}"')


def launch_installer(path: Path, version: str = "") -> None:
    """Spustí stažený instalátor (tiše) a zapíše, na jakou verzi se aktualizuje; Antivir se pak ukončí.

    Dřív instalaci spouštěl skrytý pomocný skript PowerShellu s „-ExecutionPolicy Bypass“, který ukončil
    Antivir a spustil stažený program. Přesně tak se chová malware a Defender za to Antivir.exe odstranil
    (Behavior:Win32/Execution.A!ml). Teď se instalátor spouští přímo, jako u běžných programů."""
    if not IS_WINDOWS:
        raise UpdateError("Instalace aktualizace je možná jen ve Windows.")
    folder = data_dir()
    log_path = folder / INSTALL_LOG
    log_path.unlink(missing_ok=True)
    (folder / PENDING_FILE).write_text(json.dumps({"version": version, "time": time.time(),
                                                   "from": __version__}), encoding="utf-8")
    cmd = installer_command(path, log_path)
    flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    try:
        try:
            # Mimo úlohu (job) procesu Antiviru: když ho spustila hlídací naplánovaná úloha, Windows by po jeho
            # ukončení ukončil i instalátor.
            proc = subprocess.Popen(cmd, creationflags=flags | CREATE_BREAKAWAY_FROM_JOB, close_fds=True)
        except OSError:
            proc = subprocess.Popen(cmd, creationflags=flags, close_fds=True)
    except OSError as exc:
        (folder / PENDING_FILE).unlink(missing_ok=True)
        raise UpdateError(f"Instalátor se nepodařilo spustit (zablokoval ho Windows nebo antivirus?): {exc}") from exc
    # Instalátor čeká, až se Antivir ukončí – kdyby skončil hned, nic by se nenainstalovalo a Antivir by se
    # zbytečně zavřel.
    try:
        code = proc.wait(timeout=START_CHECK)
    except subprocess.TimeoutExpired:
        log.info("Spuštěna instalace aktualizace: %s", path)
        return
    (folder / PENDING_FILE).unlink(missing_ok=True)
    raise UpdateError(f"Instalátor hned skončil (kód {code}) – možná ho zablokoval Windows nebo antivirus. "
                      f"Podrobnosti: {log_path}")


def _log_tail(path: Path, lines: int = 400) -> str:
    try:
        return "\n".join(path.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:])
    except OSError:
        return ""


def check_pending_update(now: float | None = None) -> tuple[bool, str] | None:
    """Výsledek poslední aktualizace pro oznámení po startu (jednorázově), None = nic k ohlášení."""
    path = data_dir() / PENDING_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        path.unlink(missing_ok=True)
        return None
    version = str(data.get("version") or "")
    target = parse_version(version)
    if target is None or current_version() >= target:
        path.unlink(missing_ok=True)
        return True, f"Antivir byl aktualizován na verzi {__version__}."
    now = time.time() if now is None else now
    tail = _log_tail(data_dir() / INSTALL_LOG)
    finished = "Log closed." in tail or "Exit code:" in tail
    if not finished and now - float(data.get("time") or 0) < PENDING_WAIT:
        return None  # instalace možná ještě běží (Antivir spustila hlídací úloha) – zkusit později
    path.unlink(missing_ok=True)
    reason = "instalátor se nespustil nebo ho zastavil Windows či antivirus"
    if finished:
        errors = [ln.split(" ", 2)[-1] for ln in tail.splitlines()
                  if "error" in ln.lower() or "chyba" in ln.lower() or "abort" in ln.lower()]
        reason = "instalace skončila chybou" + (f" ({errors[-1].strip()[:160]})" if errors else "")
    return False, (f"Aktualizace na verzi {version} se nezdařila: {reason}. Stáhněte instalátor ze stránky "
                   "vydání a spusťte ho ručně – nastavení i karanténa zůstanou zachované.")


def check_due(last_check: float | None, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    return not last_check or now - float(last_check) >= CHECK_INTERVAL
