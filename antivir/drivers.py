"""Zneužitelné ovladače („zabijáci antivirů“, BYOVD – Bring Your Own Vulnerable Driver).

Ransomwarové skupiny před zašifrováním disku často nahrají legálně podepsaný, ale zranitelný
ovladač (např. starou verzi ovladače z nástroje na přetaktování) a jeho pomocí z jádra Windows
ukončí antivirus i Defender. Projekt LOLDrivers (loldrivers.io, licence Apache 2.0) vede veřejný
seznam takových ovladačů i přímo škodlivých ovladačů s otisky SHA-256.

Antivir seznam jednou týdně stáhne a uloží jen otisky (malý soubor). Nový ovladač, který se
v systému objeví, porovná s otisky; Kontrola zabezpečení projde všechny nainstalované ovladače.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from . import net
from .config import IS_WINDOWS, data_dir

log = logging.getLogger(__name__)

SOURCE_URL = "https://www.loldrivers.io/api/drivers.json"
UPDATE_DAYS = 7
MAX_DOWNLOAD = 200 * 1024 * 1024
VULNERABLE, MALICIOUS = "vulnerable", "malicious"
_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")


@dataclass
class DriverHit:
    path: str
    sha256: str
    category: str      # vulnerable / malicious
    name: str          # název ovladače ze seznamu
    service: str = ""  # název služby ve Windows (pokud je znám)

    @property
    def label(self) -> str:
        if self.category == MALICIOUS:
            return f"Škodlivý ovladač jádra ({self.name})"
        return f"Zranitelný ovladač zneužívaný k vypnutí antiviru ({self.name})"


def _get(obj: dict, key: str):
    """Hodnota klíče bez ohledu na velikost písmen."""
    low = key.lower()
    for k, v in obj.items():
        if isinstance(k, str) and k.lower() == low:
            return v
    return None


def _sha256_values(obj) -> Iterable[str]:
    """Všechny otisky SHA-256 ve vzorku (otisk souboru i Authenticode)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str) and str(k).lower() == "sha256" and _SHA256.match(v):
                yield v.lower()
            elif isinstance(v, (dict, list)):
                yield from _sha256_values(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _sha256_values(v)


def parse(data) -> dict[str, list[str]]:
    """Seznam LOLDrivers (drivers.json) → {sha256: [kategorie, název]}."""
    entries = data if isinstance(data, list) else (_get(data, "drivers") or []) if isinstance(data, dict) else []
    out: dict[str, list[str]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        category = MALICIOUS if "malicious" in str(_get(entry, "Category") or "").lower() else VULNERABLE
        samples = _get(entry, "KnownVulnerableSamples") or []
        for sample in samples if isinstance(samples, list) else []:
            if not isinstance(sample, dict):
                continue
            tags = _get(entry, "Tags")
            name = str(_get(sample, "Filename") or _get(sample, "OriginalFilename")
                       or (tags[0] if isinstance(tags, list) and tags else "") or "ovladač").strip()
            for sha in _sha256_values(sample):
                if sha not in out or category == MALICIOUS:
                    out[sha] = [category, name]
    return out


class DriverList:
    def __init__(self, path: Path | None = None):
        self.path = path or (data_dir() / "vulnerable_drivers.json")
        self.hashes: dict[str, list[str]] = {}
        self.updated = 0.0
        self._lock = threading.Lock()
        self.load()

    def load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.hashes = {k: list(v) for k, v in (data.get("hashes") or {}).items()}
            self.updated = float(data.get("updated") or 0)
        except (OSError, ValueError, AttributeError):
            self.hashes, self.updated = {}, 0.0

    def save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps({"updated": self.updated, "hashes": self.hashes}), encoding="utf-8")
        os.replace(tmp, self.path)

    def __len__(self) -> int:
        return len(self.hashes)

    def due(self, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        return not self.hashes or now - self.updated > UPDATE_DAYS * 86400

    def lookup(self, sha256: str) -> tuple[str, str] | None:
        hit = self.hashes.get((sha256 or "").lower())
        return (hit[0], hit[1]) if hit else None

    def update(self, progress: Callable[[str], None] | None = None, opener=net.urlopen) -> int:
        """Stáhne aktuální seznam LOLDrivers; vrátí počet otisků."""
        import urllib.request

        if progress:
            progress("Stahuji seznam zneužívaných ovladačů (LOLDrivers)…")
        req = urllib.request.Request(SOURCE_URL, headers={"User-Agent": "Antivir", "Accept": "application/json"})
        with opener(req, timeout=120) as resp:
            raw = resp.read(MAX_DOWNLOAD + 1)
        if len(raw) > MAX_DOWNLOAD:
            raise ValueError("seznam ovladačů je neočekávaně velký")
        hashes = parse(json.loads(raw.decode("utf-8")))
        if len(hashes) < 100:
            raise ValueError(f"seznam ovladačů je neúplný ({len(hashes)} otisků)")
        with self._lock:
            self.hashes = hashes
            self.updated = time.time()
            self.save()
        log.info("Seznam zneužívaných ovladačů aktualizován: %d otisků", len(hashes))
        return len(hashes)


def file_sha256(path: str) -> str | None:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def installed_drivers() -> dict[str, str]:
    """Ovladače jádra registrované ve Windows: {název služby: cesta k souboru}."""
    if not IS_WINDOWS:
        return {}
    from . import autoruns, sysguard

    out = {}
    for name, v in sysguard.snapshot_services().items():
        if int(v.get("type") or 0) not in (0x1, 0x2):
            continue
        path = autoruns.resolve_path(sysguard._service_command(v.get("command") or ""))
        if path and os.path.isfile(path):
            out[name] = path
    return out


def check_installed(dlist: DriverList, drivers: dict[str, str] | None = None) -> list[DriverHit]:
    """Porovná nainstalované ovladače se seznamem zneužívaných."""
    if not len(dlist):
        return []
    hits = []
    for service, path in (drivers if drivers is not None else installed_drivers()).items():
        sha = file_sha256(path)
        found = dlist.lookup(sha) if sha else None
        if found:
            hits.append(DriverHit(path, sha, found[0], found[1], service))
    return hits


def disable_script(service: str) -> str:
    """Příkaz PowerShellu (s právy správce): ovladač zakázat a zastavit; projeví se nejpozději po restartu."""
    from .winutil import ps_quote

    name = ps_quote(service)
    return (f"sc.exe config {name} start= disabled | Out-Null; sc.exe stop {name} | Out-Null; "
            f"exit 0")
