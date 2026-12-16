"""Ochrana proti podvodu ClickFix („falešná CAPTCHA“, „oprava chyby“).

Podvodná stránka sama vloží do schránky příkaz a vyzve uživatele, aby stiskl Win+R
(nebo otevřel Terminál), příkaz vložil a potvrdil. Nic se nestahuje, takže běžný
antivirus nemá co zachytit. Tento modul pozná nebezpečně vypadající příkaz – spuštění
PowerShellu, mshta, msiexec apod. se stahováním z internetu, skrytým oknem nebo
zakódovaným obsahem – ve schránce, v historii okna Spustit i v příkazové řádce nového procesu.
"""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass

log = logging.getLogger(__name__)

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None

HIGH, MEDIUM = "high", "medium"
MAX_LEN = 8000

# Programy, kterými ClickFix příkaz spouští (v okně Spustit musí být první).
LAUNCHERS = ("powershell", "pwsh", "cmd", "mshta", "msiexec", "rundll32", "regsvr32", "wscript", "cscript",
             "curl", "bitsadmin", "certutil", "conhost", "finger", "forfiles", "wmic", "schtasks", "explorer",
             "msbuild", "installutil", "hh", "bash", "wsl")
PASSIVE = frozenset({"curl", "explorer", "bash", "wsl", "finger"})
LAUNCHER_EXES = frozenset(f"{n}.exe" for n in LAUNCHERS)
_LAUNCHER_RX = re.compile(
    r"(?i)(^|[\s\"'&|;(/\\])(" + "|".join(LAUNCHERS) + r")(\.exe)?(?=[\s\"'^]|$)")
_URL_RX = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"'`<>|)]{3,}|\\\\[\w.-]+@(?:ssl|\d+)\\|"
                     r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/")
SIGNALS = [
    ("stahuje z internetu", re.compile(
        r"(?i)(Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b|Net\.WebClient|DownloadString|DownloadFile|"
        r"DownloadData|Start-BitsTransfer|\bcurl(\.exe)?\s|\bwget\s|-urlcache|/transfer\b|XMLHTTP|WinHttp|"
        r"\bfinger(\.exe)?\s+\S+@)")),
    ("spouští stažený kód", re.compile(r"(?i)(\|\s*(iex|Invoke-Expression|cmd(\.exe)?|powershell(\.exe)?|pwsh)\b|\b(iex|Invoke-Expression)\s*[($]|"
                                       r"\[scriptblock\]::Create|&\s*\(\s*\[scriptblock\])")),
    ("zakódovaný příkaz", re.compile(r"(?i)(\s-(e|ec|enc\w*)\s+[A-Za-z0-9+/=]{24,}|FromBase64String|"
                                     r"\[Convert\]::FromBase64|-join\s*\(?\s*\[char)")),
    ("skryté okno", re.compile(r"(?i)(-w(indowstyle)?\s+(h(idden)?|1|min)\b|--headless\b|"
                               r"Start-Process.{0,120}-WindowStyle\s+Hidden|start\s+/min\b|/b\s+start)")),
    ("obchází zabezpečení", re.compile(r"(?i)(-ep\s+bypass|-ExecutionPolicy\s+Bypass|-nop\b.{0,40}-w|"
                                       r"Add-MpPreference|Set-MpPreference)")),
    ("spouští program z internetu", re.compile(r"(?i)(mshta(\.exe)?\s+[\"']?(https?|javascript|vbscript):|"
                                              r"msiexec(\.exe)?.{0,40}/(i|package)\s*[\"']?https?://|"
                                              r"regsvr32.{0,40}/i:\s*https?://|rundll32.{0,80}(https?://|\\\\))")),
]
# Text, kterým podvodná stránka příkaz „maskuje“ (komentář za příkazem, který uživatel v okně Spustit uvidí).
LURE = re.compile(r"(?i)(#|::|rem\s|//).{0,200}(robot|captcha|verif|ověř|over[eě]n|human|člověk|cloudflare|"
                  r"turnstile|security check|fix|oprav|update|✅|✔)")
BROWSERS = frozenset({"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe",
                      "browser.exe", "iexplore.exe", "launcher.exe", "arc.exe", "zen.exe", "librewolf.exe"})


@dataclass
class Verdict:
    severity: str
    reasons: list[str]
    url: str = ""

    @property
    def text(self) -> str:
        return ", ".join(self.reasons)


def first_url(text: str) -> str:
    m = _URL_RX.search(text or "")
    return m.group(0) if m else ""


def analyze_command(text: str, from_browser: bool = False) -> Verdict | None:
    """Vyhodnotí text jako příkaz pro okno Spustit / Terminál. None = nic nebezpečného."""
    t = (text or "").strip()
    if len(t) < 8 or len(t) > MAX_LEN:
        return None
    reasons = [name for name, rx in SIGNALS if rx.search(t)]
    names = {m.group(2).lower() for m in _LAUNCHER_RX.finditer(t)}
    launcher = bool(names)
    script = bool(names - PASSIVE)  # powershell, cmd, mshta… (ne jen curl nebo explorer)
    url = first_url(t)
    lure = bool(LURE.search(t)) and launcher
    if lure:
        reasons.insert(0, "skrývá příkaz za text o ověření")
    if not reasons:
        return None
    download = "stahuje z internetu" in reasons or "spouští program z internetu" in reasons or bool(url)
    executes = "spouští stažený kód" in reasons or "spouští program z internetu" in reasons
    encoded = "zakódovaný příkaz" in reasons
    hidden = "skryté okno" in reasons
    # Bez spouštěče (powershell, mshta…) jde o příkaz pro Terminál: varujeme jen u „stáhni a spusť“.
    if not launcher and not (download and executes):
        return None
    if lure or (download and (executes or encoded or hidden)) or (encoded and hidden) \
            or "spouští program z internetu" in reasons:
        severity = HIGH
    elif script and (download or encoded):
        severity = HIGH if from_browser else MEDIUM
    else:
        return None
    if url and "stahuje z internetu" not in reasons and "spouští program z internetu" not in reasons:
        reasons.append("obsahuje internetovou adresu")
    return Verdict(severity, reasons, url)


# ------------------------------------------------------------ historie Spustit
RUNMRU_KEY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"


def parse_runmru(values: dict[str, str]) -> list[str]:
    """Hodnoty klíče RunMRU (a, b, c…; MRUList) → příkazy (bez koncového „\\1“)."""
    out = []
    for name, value in values.items():
        if name.lower() == "mrulist" or not isinstance(value, str):
            continue
        out.append(value[:-2] if value.endswith("\\1") else value)
    return out


def read_runmru() -> list[str]:
    from .config import IS_WINDOWS

    if not IS_WINDOWS:
        return []
    import winreg

    values = {}
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUNMRU_KEY) as k:
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(k, i)
                except OSError:
                    break
                values[name] = value
                i += 1
    except OSError:
        return []
    return parse_runmru(values)


def remove_from_runmru(command: str) -> None:
    """Smaže příkaz z historie okna Spustit (aby ho uživatel omylem nespustil znovu)."""
    from .config import IS_WINDOWS

    if not IS_WINDOWS:
        return
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUNMRU_KEY, 0,
                            winreg.KEY_READ | winreg.KEY_SET_VALUE) as k:
            names, i = [], 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(k, i)
                except OSError:
                    break
                i += 1
                if isinstance(value, str) and name.lower() != "mrulist" and parse_runmru({name: value}) == [command]:
                    names.append(name)
            for name in names:
                winreg.DeleteValue(k, name)
            if names:
                try:
                    order = winreg.QueryValueEx(k, "MRUList")[0]
                    winreg.SetValueEx(k, "MRUList", 0, winreg.REG_SZ, "".join(c for c in order if c not in names))
                except OSError:
                    pass
    except OSError as exc:
        log.debug("RunMRU: %s", exc)


# --------------------------------------------------------- spuštěné procesy
def related_processes(command: str, max_age: float = 600.0) -> list[tuple[int, str]]:
    """Běžící procesy, které nejspíš spustil daný příkaz (spouštěč + stejná adresa/část příkazu)."""
    if psutil is None:
        return []
    url = first_url(command).lower()
    words = [w for w in re.findall(r"[\w./:-]{12,}", command.lower())][:6]
    now = time.time()
    out = []
    for p in psutil.process_iter(["pid", "name", "create_time"]):
        try:
            name = (p.info.get("name") or "").lower()
            if name not in LAUNCHER_EXES or now - (p.info.get("create_time") or 0) > max_age:
                continue
            cmd = " ".join(p.cmdline()).lower()
        except (psutil.Error, OSError):
            continue
        if (url and url in cmd) or (words and sum(w in cmd for w in words) >= max(1, len(words) // 2)):
            out.append((p.info["pid"], p.info.get("name") or ""))
    return out
