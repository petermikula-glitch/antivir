"""Ochrana schránky.

1. Podvržená adresa: malware typu „clipper“ hlídá schránku a zkopírované číslo účtu
   nebo adresu kryptoměnové peněženky okamžitě nahradí svou. Když se během chvilky
   po zkopírování objeví JINÁ adresa stejného typu, upozorníme a nabídneme vrátit
   původní (a ukončit program, který schránku změnil).
2. Nebezpečný odkaz: zkopírovaná adresa webu se porovná se seznamem škodlivých
   domén síťového štítu (URLhaus, ThreatFox).

Obsah schránky se zpracovává jen v počítači a do protokolu se zapisuje zkrácený."""

from __future__ import annotations

import logging
import re
import threading
import time
from dataclasses import dataclass
from typing import Callable

from .config import IS_WINDOWS

log = logging.getLogger(__name__)

SWAP_WINDOW = 2.0  # s – podvržení přijde hned po zkopírování
MAX_TEXT = 4000
_B58 = "1-9A-HJ-NP-Za-km-z"
ADDRESS_PATTERNS = [
    ("adresa Bitcoin", re.compile(rf"^(bc1[ac-hj-np-z02-9]{{25,87}}|[13][{_B58}]{{25,34}})$")),
    ("adresa Ethereum", re.compile(r"^0x[a-fA-F0-9]{40}$")),
    ("adresa Tron", re.compile(rf"^T[{_B58}]{{33}}$")),
    ("adresa Litecoin", re.compile(rf"^(ltc1[ac-hj-np-z02-9]{{25,87}}|[LM][{_B58}]{{26,33}})$")),
    ("adresa Monero", re.compile(rf"^[48][0-9AB][{_B58}]{{93}}$")),
    ("číslo účtu IBAN", re.compile(r"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$")),
    ("číslo účtu", re.compile(r"^(\d{1,6}-)?\d{2,10}/\d{4}$")),
]
URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"']{3,300}")


def address_kind(text: str) -> str | None:
    """Druh platební adresy (účet, IBAN, kryptoměna) nebo None."""
    t = (text or "").strip()
    if not t or len(t) > 120 or "\n" in t:
        return None
    compact = t.replace(" ", "")
    for name, rx in ADDRESS_PATTERNS:
        if rx.match(compact if name.startswith("číslo") else t):
            return name
    return None


def _norm(text: str) -> str:
    """Bez mezer a velikosti písmen – přeformátování (např. IBAN s mezerami) není podvržení."""
    return "".join((text or "").split()).upper()


def mask(text: str) -> str:
    t = (text or "").strip()
    return t if len(t) <= 14 else f"{t[:6]}…{t[-4:]}"


def urls(text: str, limit: int = 5) -> list[str]:
    return URL_RE.findall((text or "")[:MAX_TEXT])[:limit]


@dataclass
class ClipboardAlert:
    kind: str           # "swap" nebo "link"
    title: str
    detail: str
    original: str = ""  # u podvržení: původní (správný) obsah
    replaced: str = ""
    pid: int | None = None
    process: str = ""
    exe: str = ""
    severity: str = ""


class ClipboardGuard:
    """Zpracování změn schránky (logika nezávislá na Windows – testovatelná)."""

    def __init__(self, on_alert: Callable[[ClipboardAlert], None] | None = None, blocklist=None,
                 clock=time.monotonic):
        self.on_alert = on_alert
        self.blocklist = blocklist
        self.clock = clock
        self._last_text = ""
        self._last_kind: str | None = None
        self._last_time = -1e9
        self._restored = ""  # text vrácený námi – nehlásit znovu
        self.check_commands = True  # ochrana proti podvodu ClickFix
        self.allowed: set[str] = set()  # příkazy, které uživatel označil jako v pořádku

    def process(self, text: str, owner: tuple[int | None, str, str] = (None, "", "")) -> list[ClipboardAlert]:
        text = (text or "")[:MAX_TEXT]
        now = self.clock()
        alerts: list[ClipboardAlert] = []
        if not text or text == self._last_text:
            return alerts
        kind = address_kind(text)
        pid, name, exe = owner
        if (kind and kind == self._last_kind and now - self._last_time <= SWAP_WINDOW
                and _norm(text) != _norm(self._last_text) and text != self._restored):
            who = f"{name} (PID {pid})" if pid else "neznámý program"
            alerts.append(ClipboardAlert(
                "swap", "Podvržený obsah schránky!",
                f"Zkopírovali jste {kind.replace('adresa', 'adresu', 1)} {mask(self._last_text)}, ale hned "
                f"potom {who} obsah schránky nahradil za {mask(text)}. Takto malware krade platby – "
                "podvržený údaj NEVKLÁDEJTE.",
                self._last_text, text, pid, name, exe))
        elif self.check_commands and (verdict := self._command(text, name)) is not None:
            src = f" (zkopírováno v {name})" if name else ""
            alerts.append(ClipboardAlert(
                "command", "Nebezpečný příkaz ve schránce!" if verdict.severity == "high"
                else "Příkaz ke stažení programu ve schránce",
                f"Ve schránce je příkaz, který {verdict.text}{src}. Podvodné stránky („ověřte, že nejste "
                "robot“, „opravte chybu“) takto navádějí ke stisku Win+R nebo otevření Terminálu, vložení "
                "a potvrzení – tím si malware spustíte sami. Příkaz NIKAM NEVKLÁDEJTE.",
                text, "", pid, name, exe, verdict.severity))
        if self.blocklist is not None and not alerts:
            for url in urls(text):
                from .netshield import host_of

                host = host_of(url if "://" in url else "http://" + url)
                threat = host and (self.blocklist.match_domain(host) or self.blocklist.match_ip(host))
                if threat:
                    alerts.append(ClipboardAlert("link", "Nebezpečný odkaz ve schránce",
                                                 f"Zkopírovaný odkaz vede na {host} – {threat}. Neotvírejte ho."))
                    break
        self._last_text, self._last_kind, self._last_time = text, kind, now
        for a in alerts:
            log.warning("Schránka: %s – %s", a.title, a.detail)
            if self.on_alert:
                try:
                    self.on_alert(a)
                except Exception:
                    log.exception("Chyba v obsluze upozornění schránky")
        return alerts

    def _command(self, text: str, owner_name: str):
        from .clickfix import BROWSERS, analyze_command

        if _norm(text) in self.allowed:
            return None
        return analyze_command(text, from_browser=(owner_name or "").lower() in BROWSERS)

    def allow(self, text: str) -> None:
        """Uživatel potvrdil, že příkaz zkopíroval záměrně – podruhé ho nehlásit."""
        self.allowed.add(_norm(text))

    def mark_restored(self, text: str) -> None:
        self._restored = text
        self._last_text = text


# ------------------------------------------------------------------ Windows
class WinClipboard:
    CF_UNICODETEXT = 13

    def __init__(self):
        import ctypes
        from ctypes import wintypes

        self.ct = ctypes
        u, k = ctypes.windll.user32, ctypes.windll.kernel32
        u.GetClipboardData.restype = wintypes.HANDLE
        u.GetClipboardData.argtypes = [wintypes.UINT]
        u.SetClipboardData.restype = wintypes.HANDLE
        u.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
        u.OpenClipboard.argtypes = [wintypes.HWND]
        u.GetClipboardOwner.restype = wintypes.HWND
        u.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        k.GlobalLock.restype = ctypes.c_void_p
        k.GlobalLock.argtypes = [wintypes.HGLOBAL]
        k.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
        k.GlobalAlloc.restype = wintypes.HGLOBAL
        k.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
        self.u, self.k, self.wt = u, k, wintypes

    def sequence(self) -> int:
        return int(self.u.GetClipboardSequenceNumber())

    def _open(self) -> bool:
        for _ in range(5):
            if self.u.OpenClipboard(None):
                return True
            time.sleep(0.05)
        return False

    def read_text(self) -> str:
        if not self.u.IsClipboardFormatAvailable(self.CF_UNICODETEXT) or not self._open():
            return ""
        try:
            handle = self.u.GetClipboardData(self.CF_UNICODETEXT)
            if not handle:
                return ""
            ptr = self.k.GlobalLock(handle)
            if not ptr:
                return ""
            try:
                return self.ct.wstring_at(ptr)[:MAX_TEXT]
            finally:
                self.k.GlobalUnlock(handle)
        finally:
            self.u.CloseClipboard()

    def write_text(self, text: str) -> bool:
        data = self.ct.create_unicode_buffer(text)
        size = self.ct.sizeof(data)
        if not self._open():
            return False
        try:
            self.u.EmptyClipboard()
            handle = self.k.GlobalAlloc(0x0002, size)  # GMEM_MOVEABLE
            ptr = self.k.GlobalLock(handle) if handle else None
            if not ptr:
                return False
            self.ct.memmove(ptr, data, size)
            self.k.GlobalUnlock(handle)
            return bool(self.u.SetClipboardData(self.CF_UNICODETEXT, handle))
        finally:
            self.u.CloseClipboard()

    def clear(self) -> bool:
        if not self._open():
            return False
        try:
            return bool(self.u.EmptyClipboard())
        finally:
            self.u.CloseClipboard()

    def owner(self) -> tuple[int | None, str, str]:
        hwnd = self.u.GetClipboardOwner()
        if not hwnd:
            return None, "", ""
        pid = self.wt.DWORD()
        self.u.GetWindowThreadProcessId(hwnd, self.ct.byref(pid))
        if not pid.value:
            return None, "", ""
        try:
            import psutil

            p = psutil.Process(pid.value)
            return pid.value, p.name(), p.exe() or ""
        except Exception:
            return pid.value, "", ""


class ClipboardMonitor:
    """Vlákno hlídající schránku (změnu pozná podle levného čísla verze schránky)."""

    def __init__(self, guard: ClipboardGuard, interval: float = 0.3):
        self.guard = guard
        self.interval = interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.clip: WinClipboard | None = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.running or not IS_WINDOWS:
            return
        self.clip = WinClipboard()
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="clipboard", daemon=True)
        self._thread.start()
        log.info("Ochrana schránky spuštěna")

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3)
        self._thread = None

    def restore(self, text: str) -> bool:
        if self.clip is None:
            return False
        self.guard.mark_restored(text)
        return self.clip.write_text(text)

    def clear(self) -> bool:
        """Vymaže schránku (nebezpečný příkaz už nepůjde vložit)."""
        if self.clip is None:
            return False
        self.guard.mark_restored("")
        return self.clip.clear()

    def _loop(self) -> None:
        clip = self.clip
        seq = clip.sequence()
        while not self._stop.wait(self.interval):
            try:
                now = clip.sequence()
                if now == seq:
                    continue
                seq = now
                text = clip.read_text()
                if text:
                    self.guard.process(text, clip.owner())
            except Exception as exc:  # pragma: no cover - jen Windows
                log.debug("Ochrana schránky: %s", exc)
