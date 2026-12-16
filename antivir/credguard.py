"""Ochrana hesel a přihlášení v prohlížečích před zloději hesel (infostealery).

Zloději hesel (Lumma, ACR Stealer, Vidar…) po spuštění hned otevřou databáze prohlížečů
s uloženými hesly a cookies („Login Data“, „Cookies“, Firefox „logins.json“…), peněženky
kryptoměn nebo relaci Telegramu, zkopírují je a odešlou útočníkovi.

Antivir sleduje programy, které se právě spustily mimo Program Files a Windows (tam
malware běží skoro vždy), a ještě zhruba minutu kontroluje, které soubory mají otevřené.
Jakmile neznámý program sáhne na soubor s hesly, pozastaví se. Omezení: bez ovladače jádra
jde o průběžnou kontrolu (každé 2 s) – velmi rychlé zkopírování může proběhnout dřív.
"""

from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass, field
from typing import Callable

log = logging.getLogger(__name__)

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None

WATCH_SECONDS = 75.0
CHECK_EVERY = 2.0
MAX_WATCHED = 8

BROWSER_PROCS = frozenset({"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe",
                           "browser.exe", "iexplore.exe", "launcher.exe", "arc.exe", "zen.exe", "librewolf.exe",
                           "waterfox.exe", "thunderbird.exe", "msedgewebview2.exe", "chromium.exe",
                           "opera_gx.exe", "operagx.exe", "yandex.exe", "telegram.exe", "exodus.exe",
                           "electrum.exe", "atomic wallet.exe"})
CHROMIUM_FILES = frozenset({"login data", "login data for account", "cookies", "web data", "local state"})
FIREFOX_FILES = frozenset({"logins.json", "key4.db", "key3.db", "cookies.sqlite", "signons.sqlite"})
CHROMIUM_DIRS = ("\\user data\\", "\\opera software\\")
SECRET_DIRS = (
    "\\exodus\\exodus.wallet\\", "\\electrum\\wallets\\", "\\atomic\\local storage\\leveldb\\",
    "\\ethereum\\keystore\\", "\\bitcoin\\wallets\\", "\\telegram desktop\\tdata\\",
    # peněženky v prohlížeči: MetaMask, Phantom, Trust Wallet, Coinbase Wallet
    "\\local extension settings\\nkbihfbeogaeaoehlefnkodbefgpgknn", "\\local extension settings\\bfnaelmomeimhlpmgjnjophhpkkoljpa",
    "\\local extension settings\\egjidjbpglichdcondbcbdnbeeppgdph", "\\local extension settings\\hnfanknocfeofbddgcijnmhnfnkdnaad",
)


def describe(path: str) -> str | None:
    """Co je soubor zač (pro upozornění), nebo None, pokud nejde o soubor s hesly."""
    p = (path or "").lower().replace("/", "\\")
    base = p.rsplit("\\", 1)[-1]
    if base in CHROMIUM_FILES and any(d in p for d in CHROMIUM_DIRS):
        return "cookies prohlížeče (přihlášení)" if base == "cookies" else \
            "klíč k heslům prohlížeče" if base == "local state" else "uložená hesla prohlížeče"
    if base in FIREFOX_FILES and "\\mozilla\\firefox\\profiles\\" in p:
        return "cookies Firefoxu" if base == "cookies.sqlite" else "uložená hesla Firefoxu"
    if "\\telegram desktop\\tdata\\" in p:
        return "přihlášení do Telegramu"
    if any(d in p for d in SECRET_DIRS):
        return "peněženka kryptoměn"
    return None


def _trusted_location(exe: str) -> bool:
    low = os.path.normcase(exe or "")
    roots = [os.environ.get(v, "") for v in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "SystemRoot")]
    return any(r and low.startswith(os.path.normcase(r).rstrip("\\/") + os.sep) for r in roots)


def is_candidate(name: str, exe: str, own_pid: int | None = None) -> bool:
    """Má smysl nový proces hlídat? (ne prohlížeče, ne programy v Program Files a Windows)"""
    if not exe or (name or "").lower() in BROWSER_PROCS:
        return False
    return not _trusted_location(exe)


@dataclass
class CredentialAlert:
    pid: int
    name: str
    exe: str
    files: list[str]
    what: list[str]
    suspended: bool = False
    signer: str = ""
    extra: dict = field(default_factory=dict)


class CredentialGuard:
    """Volá ho vlákno štítu chování: `consider` pro každý nový proces, `tick` při každém kole."""

    def __init__(self, settings, on_alert: Callable[[CredentialAlert], None] | None = None,
                 suspender: Callable[[int], bool] | None = None, signer: Callable[[str], tuple] | None = None,
                 clock=time.monotonic, open_files: Callable[[int], list[str]] | None = None):
        self.settings = settings
        self.on_alert = on_alert
        self._suspend = suspender
        self._signer = signer
        self.clock = clock
        self._open_files = open_files or _open_files
        self.watch: dict[int, tuple[float, str, str]] = {}
        self._last = -1e9

    @property
    def enabled(self) -> bool:
        return bool(self.settings.get("credential_guard"))

    def _trusted(self, exe: str) -> bool:
        low = os.path.normcase(exe)
        return any(os.path.normcase(t) == low for t in (self.settings.get("credential_trusted") or []))

    def consider(self, pid: int, name: str, exe: str) -> None:
        if not self.enabled or len(self.watch) >= MAX_WATCHED or not is_candidate(name, exe):
            return
        if self._trusted(exe):
            return
        self.watch[pid] = (self.clock() + WATCH_SECONDS, name, exe)

    def tick(self) -> list[CredentialAlert]:
        now = self.clock()
        if not self.watch or now - self._last < CHECK_EVERY:
            return []
        self._last = now
        alerts = []
        for pid, (deadline, name, exe) in list(self.watch.items()):
            if now > deadline:
                self.watch.pop(pid, None)
                continue
            try:
                files = self._open_files(pid)
            except Exception:  # proces skončil nebo k němu není přístup
                self.watch.pop(pid, None)
                continue
            hits = [(f, describe(f)) for f in files]
            hits = [(f, w) for f, w in hits if w]
            if not hits:
                continue
            self.watch.pop(pid, None)
            alert = self._handle(pid, name, exe, hits)
            if alert is not None:
                alerts.append(alert)
        return alerts

    def _handle(self, pid: int, name: str, exe: str, hits: list[tuple[str, str]]) -> CredentialAlert | None:
        from .ransomware import suspend as _suspend

        suspended = bool((self._suspend or _suspend)(pid))
        signer = ""
        try:
            status, signer = (self._signer or _signature)(exe)
        except Exception:
            status = ""
        what = sorted({w for _, w in hits})
        if status == "Valid":
            # Podepsaný program (zálohování, správce hesel, import dat) – jen záznam, nic neblokujeme.
            if suspended:
                from .ransomware import resume

                resume(pid)
            log.info("Ochrana hesel: podepsaný program %s (%s) četl %s", name, signer, ", ".join(what))
            return None
        alert = CredentialAlert(pid, name, exe, [f for f, _ in hits][:6], what, suspended, signer)
        log.warning("Ochrana hesel: %s (PID %d) otevřel %s – %s", name, pid, ", ".join(what),
                    "pozastaven" if suspended else "nepodařilo se pozastavit")
        if self.on_alert:
            try:
                self.on_alert(alert)
            except Exception:
                log.exception("Chyba v obsluze ochrany hesel")
        return alert


def _open_files(pid: int) -> list[str]:
    if psutil is None:
        return []
    return [f.path for f in psutil.Process(pid).open_files()]


def _signature(exe: str) -> tuple[str, str]:
    from .winutil import get_signatures

    info = get_signatures([exe]).get(os.path.normcase(os.path.abspath(exe)))
    return info if info else ("", "")
