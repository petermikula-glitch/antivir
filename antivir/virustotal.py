"""Ověření otisku souboru ve VirusTotal (API v3).

Odesílá se jen otisk SHA-256, nikdy obsah souboru. Veřejný (bezplatný) klíč smí
4 dotazy za minutu a 500 denně a jen pro nekomerční použití – limity hlídáme.
"""

from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

from . import __version__

API = "https://www.virustotal.com/api/v3/files/"
GUI = "https://www.virustotal.com/gui/file/"
MIN_INTERVAL = 15.5  # 4 dotazy za minutu
DAILY_LIMIT = 500
MALICIOUS_THRESHOLD = 5  # od kolika detekcí považujeme soubor za škodlivý


class VTError(Exception):
    pass


@dataclass
class VTResult:
    sha256: str
    known: bool
    malicious: int = 0
    suspicious: int = 0
    total: int = 0
    label: str = ""
    name: str = ""

    @property
    def link(self) -> str:
        return GUI + self.sha256

    @property
    def verdict(self) -> str:
        """malware / suspicious / clean / unknown"""
        if not self.known:
            return "unknown"
        if self.malicious >= MALICIOUS_THRESHOLD:
            return "malware"
        if self.malicious or self.suspicious >= 3:
            return "suspicious"
        return "clean"

    @property
    def summary(self) -> str:
        if not self.known:
            return "VirusTotal soubor nezná"
        text = f"VirusTotal: {self.malicious}/{self.total} antivirů hlásí hrozbu"
        return text + (f" ({self.label})" if self.label and self.malicious else "")


def parse_report(sha256: str, data: dict) -> VTResult:
    attrs = (data.get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    total = sum(int(stats.get(k) or 0) for k in ("malicious", "suspicious", "undetected", "harmless"))
    label = ((attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")) or ""
    return VTResult(sha256, True, int(stats.get("malicious") or 0), int(stats.get("suspicious") or 0), total,
                    label, attrs.get("meaningful_name") or "")


class VirusTotal:
    """Klient s hlídáním limitů. `state` je slovník {day, count} uložený v nastavení."""

    def __init__(self, api_key: str, settings=None, opener=urllib.request.urlopen, clock=time.monotonic,
                 sleeper=time.sleep):
        self.api_key = api_key.strip()
        self.settings = settings
        self.opener = opener
        self.clock = clock
        self.sleep = sleeper
        self._lock = threading.Lock()
        self._last = -MIN_INTERVAL
        self._cache: dict[str, VTResult] = {}

    @property
    def configured(self) -> bool:
        return bool(self.api_key)

    def _take_quota(self) -> None:
        today = time.strftime("%Y-%m-%d")
        if self.settings is None:
            return
        if self.settings.get("vt_day") != today:
            self.settings.set("vt_day", today)
            self.settings.set("vt_count", 0)
        if int(self.settings.get("vt_count") or 0) >= DAILY_LIMIT:
            raise VTError("Denní limit VirusTotal (500 dotazů) je vyčerpán.")
        self.settings.increment("vt_count")

    def lookup(self, sha256: str, wait: bool = True) -> VTResult:
        sha256 = sha256.lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise VTError("neplatný otisk SHA-256")
        if not self.configured:
            raise VTError("Není zadán API klíč VirusTotal (Nastavení).")
        if sha256 in self._cache:
            return self._cache[sha256]
        with self._lock:
            delay = self._last + MIN_INTERVAL - self.clock()
            if delay > 0:
                if not wait:
                    raise VTError("Limit 4 dotazy za minutu – zkuste to za chvíli.")
                self.sleep(delay)
            self._take_quota()
            self._last = self.clock()
            req = urllib.request.Request(API + sha256, headers={
                "x-apikey": self.api_key, "Accept": "application/json", "User-Agent": f"Antivir/{__version__}"})
            try:
                with self.opener(req, timeout=30) as resp:
                    result = parse_report(sha256, json.loads(resp.read().decode("utf-8")))
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    result = VTResult(sha256, False)
                elif exc.code in (401, 403):
                    raise VTError("VirusTotal odmítl API klíč – zkontrolujte ho v Nastavení.") from exc
                elif exc.code == 429:
                    raise VTError("Překročen limit dotazů VirusTotal – zkuste to později.") from exc
                else:
                    raise VTError(f"VirusTotal: HTTP {exc.code}") from exc
            except (urllib.error.URLError, OSError, ValueError) as exc:
                raise VTError(f"VirusTotal je nedostupný: {exc}") from exc
        self._cache[sha256] = result
        return result
