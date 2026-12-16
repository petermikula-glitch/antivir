"""Sledování chování procesů: podezřelé příkazové řádky a vztahy rodič–potomek.

Zachytí typické kroky útoků: makro v dokumentu Office spouští PowerShell,
zamaskovaný (zakódovaný) PowerShell stahuje kód z internetu, systémové nástroje
zneužité ke stažení malwaru (certutil, mshta, regsvr32, bitsadmin…) a příprava
ransomwaru – mazání stínových kopií a záloh. U nejnebezpečnějších akcí se proces
okamžitě pozastaví.

Nové procesy se zjišťují porovnáním seznamu PID (jedno levné systémové volání
dvakrát za sekundu); podrobnosti (příkazová řádka, rodič) se čtou jen u procesů,
kterých se pravidla týkají. Omezení: velmi krátké procesy mohou uniknout – úplné
sledování by vyžadovalo ovladač jádra nebo práva správce (ETW).
"""

from __future__ import annotations

import logging
import os
import re
import threading
from dataclasses import dataclass, field
from typing import Callable

from .clickfix import LAUNCHER_EXES, analyze_command

log = logging.getLogger(__name__)

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None

HIGH, MEDIUM = "high", "medium"

OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "mspub.exe", "visio.exe",
          "msaccess.exe", "eqnedt32.exe", "acrord32.exe", "acrobat.exe", "foxitpdfreader.exe"}
SCRIPT_HOSTS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msiexec.exe", "wmic.exe",
                "schtasks.exe", "curl.exe", "installutil.exe", "msbuild.exe", "forfiles.exe"}


@dataclass
class Rule:
    id: str
    severity: str
    title: str
    process: tuple[str, ...]  # názvy procesů (prázdné = libovolný)
    pattern: re.Pattern
    suspend: bool = False


def _rx(p: str) -> re.Pattern:
    return re.compile(p, re.I | re.S)


RULES = [
    Rule("shadow_delete", HIGH, "Mazání stínových kopií (typická příprava ransomwaru)",
         ("vssadmin.exe", "wmic.exe", "powershell.exe", "pwsh.exe", "cmd.exe", "diskshadow.exe"),
         _rx(r"(vssadmin(\.exe)?\W+delete\W+shadows|shadowcopy\W+delete|delete\W+shadowcopy|"
             r"Win32_ShadowCopy.{0,80}(Delete|Remove-|\.Delete\()|vssadmin(\.exe)?\W+resize\W+shadowstorage.{0,60}maxsize=\d+[KM]?B)"),
         suspend=True),
    Rule("backup_delete", HIGH, "Mazání záloh nebo vypnutí obnovení systému",
         ("wbadmin.exe", "bcdedit.exe", "cmd.exe", "powershell.exe", "pwsh.exe"),
         _rx(r"(wbadmin(\.exe)?\W+delete\W+(catalog|systemstatebackup|backup)|"
             r"bcdedit(\.exe)?.{0,40}recoveryenabled\W+no|bcdedit(\.exe)?.{0,40}bootstatuspolicy\W+ignoreallfailures)"),
         suspend=True),
    Rule("defender_tamper", HIGH, "Pokus o vypnutí Microsoft Defenderu",
         ("powershell.exe", "pwsh.exe", "cmd.exe", "reg.exe"),
         _rx(r"(Set-MpPreference.{0,80}-Disable(RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|"
             r"ScriptScanning|IntrusionPreventionSystem)\s+(\$true|1)|"
             r"Add-MpPreference.{0,40}-ExclusionPath\s+['\"]?[a-z]:\\['\"]?(\s|$)|"
             r"Windows Defender.{0,60}DisableAntiSpyware)"),
         suspend=True),
    Rule("encoded_ps", MEDIUM, "Zamaskovaný (zakódovaný) příkaz PowerShellu",
         ("powershell.exe", "pwsh.exe"),
         _rx(r"\s-(e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|"
             r"encodedcomma|encodedcomman|encodedcommand)\s+[A-Za-z0-9+/=]{40,}")),
    Rule("ps_download", HIGH, "PowerShell stahuje a spouští kód z internetu",
         ("powershell.exe", "pwsh.exe"),
         _rx(r"((iex|Invoke-Expression).{0,200}(DownloadString|DownloadData|Invoke-WebRequest|iwr|irm|"
             r"Invoke-RestMethod|Net\.WebClient)|(DownloadString|DownloadData|Invoke-RestMethod|irm)\s*\(?\s*['\"]?"
             r"https?://.{0,200}\|\s*(iex|Invoke-Expression))")),
    Rule("ps_hidden_download", MEDIUM, "Skrytý PowerShell stahuje soubor",
         ("powershell.exe", "pwsh.exe"),
         _rx(r"-(w|win|window|windowstyle)\s+(h|hidden|1)\b.{0,300}(https?://|DownloadFile|Start-BitsTransfer)")),
    Rule("certutil_download", HIGH, "Zneužití certutil ke stažení nebo dekódování souboru",
         ("certutil.exe",), _rx(r"(-urlcache.{0,20}(-f|-split)|-decode(hex)?\s|-verifyctl.{0,20}https?://)")),
    Rule("mshta_remote", HIGH, "mshta spouští skript z internetu",
         ("mshta.exe",), _rx(r"(https?://|javascript:|vbscript:)")),
    Rule("regsvr32_remote", HIGH, "regsvr32 načítá skript z internetu (Squiblydoo)",
         ("regsvr32.exe",), _rx(r"/i:\s*https?://|scrobj\.dll")),
    Rule("rundll32_script", HIGH, "rundll32 spouští skript",
         ("rundll32.exe",), _rx(r"(javascript:|vbscript:|mshtml,RunHTMLApplication|url\.dll,.{0,30}https?://)")),
    Rule("bitsadmin_download", MEDIUM, "bitsadmin stahuje soubor",
         ("bitsadmin.exe",), _rx(r"/(transfer|addfile)\b.{0,200}https?://")),
    Rule("wmic_create", MEDIUM, "Spuštění programu přes WMI",
         ("wmic.exe",), _rx(r"process\s+call\s+create")),
    Rule("schtask_script", MEDIUM, "Naplánovaná úloha spouští skript",
         ("schtasks.exe",), _rx(r"/create.{0,300}(powershell|pwsh|mshta|wscript|cscript|cmd\s*/c).{0,200}"
                                r"(-enc|https?://|\\AppData\\|\\Temp\\|\\Users\\Public\\)")),
    Rule("script_from_temp", MEDIUM, "Skript spouštěný ze složky pro dočasné soubory nebo staženého archivu",
         ("wscript.exe", "cscript.exe", "mshta.exe"),
         _rx(r"(\\AppData\\Local\\Temp\\|\\Downloads\\|\\Users\\Public\\|\.zip\\).{0,200}\.(js|jse|vbs|vbe|wsf|hta)\b")),
    Rule("lsass_dump", HIGH, "Pokus o výpis paměti procesu LSASS (krádež hesel)",
         ("rundll32.exe", "procdump.exe", "procdump64.exe", "powershell.exe", "pwsh.exe"),
         _rx(r"(comsvcs(\.dll)?.{0,10},\s*#?(24|MiniDump)|procdump.{0,60}lsass|Out-Minidump.{0,60}lsass)"),
         suspend=True),
]


@dataclass
class BehaviorAlert:
    pid: int
    name: str
    exe: str
    cmdline: str
    parent: str
    parent_pid: int
    rule_id: str
    title: str
    severity: str
    suspended: bool = False
    extra: list[str] = field(default_factory=list)


CHROMIUM = frozenset({"chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe", "opera.exe", "browser.exe"})
_DEBUG_RX = _rx(r"--remote-debugging-(port|pipe)\b")
_UDD_RX = _rx(r"--user-data-dir\s*=?\s*\"?([^\"]+?)\"?(\s+--|\s*$)")
_REAL_PROFILE_RX = _rx(r"\\(google\\chrome( beta| dev| sxs)?|microsoft\\edge( beta| dev| sxs)?|"
                       r"bravesoftware\\brave-browser|vivaldi|opera software\\[^\\]+|yandex\\yandexbrowser|"
                       r"chromium)\\user data\\?$")


def browser_debug_theft(name: str, cmdline: str, parent: str) -> bool:
    """Prohlížeč spuštěný s ladicím portem nad skutečným profilem uživatele – způsob, jak zloději hesel
    obcházejí šifrování cookies (App-Bound Encryption). Automatizační nástroje používají dočasný profil."""
    if name not in CHROMIUM or parent in CHROMIUM or not _DEBUG_RX.search(cmdline or ""):
        return False
    m = _UDD_RX.search(cmdline)
    return m is None or bool(_REAL_PROFILE_RX.search(m.group(1).strip().rstrip("\\")+"\\"))


def evaluate(name: str, cmdline: str, parent: str) -> list[Rule | tuple]:
    """Vrátí porušená pravidla: Rule, nebo (id, závažnost, název[, pozastavit]).
    Kromě RULES kontroluje i vztah rodič–potomek."""
    name = (name or "").lower()
    parent = (parent or "").lower()
    hits: list = []
    if parent == "explorer.exe" and name in LAUNCHER_EXES and name != "explorer.exe":
        verdict = analyze_command(cmdline)
        if verdict is not None:
            hits.append(("clickfix", verdict.severity,
                         f"Spuštěn nebezpečný příkaz vložený do okna Spustit – podvod ClickFix ({verdict.text})",
                         verdict.severity == HIGH))
    if browser_debug_theft(name, cmdline, parent):
        hits.append(("browser_debug", HIGH, "Prohlížeč spuštěn skrytě s ladicím přístupem k vašemu profilu – "
                                            "typický způsob krádeže hesel a přihlášení (cookies)", True))
    for rule in RULES:
        if rule.process and name not in rule.process:
            continue
        if rule.pattern.search(cmdline or ""):
            hits.append(rule)
    if parent in OFFICE and name in SCRIPT_HOSTS:
        hits.append(("office_child", HIGH, f"Dokument ({parent}) spustil {name} – typické pro škodlivé makro"))
    return hits


# Procesy, u kterých má smysl číst příkazovou řádku (ostatní se přeskočí – šetří procesor).
WATCHED = frozenset(SCRIPT_HOSTS | {p for r in RULES for p in r.process} | LAUNCHER_EXES | CHROMIUM)


class BehaviorMonitor:
    def __init__(self, settings, on_alert: Callable[[BehaviorAlert], None] | None = None, interval: float = 0.5,
                 suspender: Callable[[int], bool] | None = None):
        self.settings = settings
        self.on_alert = on_alert
        self.interval = interval
        self._suspend = suspender
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._seen: set[int] = set()
        self._alerted: set[tuple[int, str]] = set()
        self._own = os.getpid()
        from .credguard import CredentialGuard

        self.creds = CredentialGuard(settings, suspender=suspender)

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if psutil is None or self.running:
            return
        self._stop.clear()
        self._seen = set(psutil.pids())  # už běžící procesy kontroluje sken procesů
        self._thread = threading.Thread(target=self._loop, name="behavior", daemon=True)
        self._thread.start()
        log.info("Sledování chování procesů spuštěno")

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3)
        self._thread = None

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                self.poll()
            except Exception as exc:  # pragma: no cover - nesmí shodit vlákno
                log.debug("Sledování chování: %s", exc)

    def poll(self) -> list[BehaviorAlert]:
        pids = set(psutil.pids())
        new = pids - self._seen
        self._seen = pids
        if self._alerted:
            self._alerted = {a for a in self._alerted if a[0] in pids}
        alerts = []
        for pid in sorted(new):
            alert = self.check_pid(pid)
            if alert is not None:
                alerts.append(alert)
                if self.on_alert:
                    self.on_alert(alert)
        self.creds.tick()
        return alerts

    def _trusted(self, exe: str, cmdline: str) -> bool:
        low = (exe + " " + cmdline).lower()
        return any(t and t.lower() in low for t in (self.settings.get("behavior_trusted") or []))

    def check_pid(self, pid: int) -> BehaviorAlert | None:
        if pid in (0, 4, self._own):
            return None
        try:
            p = psutil.Process(pid)
            with p.oneshot():
                name = p.name()
                if self.creds.enabled:
                    try:
                        self.creds.consider(pid, name, p.exe() or "")
                    except (psutil.Error, OSError):
                        pass
                if name.lower() not in WATCHED and all(r.process for r in RULES):
                    return None  # běžný program – příkazovou řádku nečteme
                exe = p.exe() or ""
                cmd = " ".join(p.cmdline())
                ppid = p.ppid()
            try:
                parent = psutil.Process(ppid).name()
            except (psutil.Error, OSError):
                parent = ""
        except (psutil.Error, OSError):
            return None
        hits = evaluate(name, cmd, parent)
        if not hits or self._trusted(exe, cmd):
            return None
        first = hits[0]
        if isinstance(first, Rule):
            rule_id, severity, title, suspend = first.id, first.severity, first.title, first.suspend
        else:
            rule_id, severity, title = first[:3]
            suspend = bool(first[3]) if len(first) > 3 else False
        if (pid, rule_id) in self._alerted:
            return None
        self._alerted.add((pid, rule_id))
        suspended = False
        if suspend:
            from .ransomware import suspend as _suspend

            suspended = bool((self._suspend or _suspend)(pid))
        extra = [h.title if isinstance(h, Rule) else h[2] for h in hits[1:]]
        alert = BehaviorAlert(pid, name, exe, cmd[:2000], parent, ppid, rule_id, title, severity, suspended, extra)
        log.warning("Chování: %s – %s (PID %d): %s", title, name, pid, cmd[:300])
        return alert
