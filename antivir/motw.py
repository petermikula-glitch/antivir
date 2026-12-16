"""Značka „Mark of the Web“ – Windows ji připojí ke staženým souborům (alternativní
datový proud Zone.Identifier). Podle ní poznáme programy z internetu, které si
zaslouží přísnější kontrolu: tudy se malware dostává do počítače nejčastěji."""

from __future__ import annotations

import os
from dataclasses import dataclass

from .config import IS_WINDOWS

# Zóny Internet Exploreru / Windows
ZONE_NAMES = {0: "tento počítač", 1: "místní síť", 2: "důvěryhodné weby", 3: "internet", 4: "nebezpečné weby"}
INTERNET = 3

# Typy souborů, které mohou spustit kód (včetně kontejnerů, ve kterých malware chodí).
RISKY_EXT = (
    ".exe", ".msi", ".msix", ".appx", ".appxbundle", ".msixbundle", ".dll", ".scr", ".com", ".pif", ".cpl",
    ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".url", ".reg",
    ".jar", ".iso", ".img", ".vhd", ".vhdx", ".zip", ".7z", ".rar", ".cab", ".one", ".chm", ".xll",
    ".docm", ".xlsm", ".pptm",
)


@dataclass
class MotW:
    zone: int
    host_url: str = ""
    referrer: str = ""

    @property
    def from_internet(self) -> bool:
        return self.zone >= INTERNET

    @property
    def source(self) -> str:
        """Odkud soubor pochází – doména stránky nebo název zóny."""
        from .netshield import host_of

        for url in (self.host_url, self.referrer):
            host = host_of(url) if url and "://" in url else ""
            if host:
                return host
        return ZONE_NAMES.get(self.zone, f"zóna {self.zone}")


def parse(text: str) -> MotW | None:
    """Obsah Zone.Identifier ([ZoneTransfer] ZoneId=3, HostUrl=…, ReferrerUrl=…)."""
    values = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            values[key.strip().lower()] = value.strip()
    try:
        zone = int(values.get("zoneid", ""))
    except ValueError:
        return None
    return MotW(zone, values.get("hosturl", ""), values.get("referrerurl", ""))


def read(path: str, opener=open) -> MotW | None:
    """Přečte značku souboru; None = značku nemá (nebo nejde o NTFS/Windows)."""
    if not IS_WINDOWS and opener is open:
        return None
    try:
        with opener(str(path) + ":Zone.Identifier", "r", encoding="utf-8", errors="replace") as fh:
            return parse(fh.read(8192))
    except OSError:
        return None


def is_risky(path: str) -> bool:
    return os.path.splitext(str(path))[1].lower() in RISKY_EXT
