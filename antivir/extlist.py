"""Databáze známých škodlivých rozšíření prohlížečů Chrome a Edge.

Škodlivá rozšíření kradou hesla a přihlášení, sledují, co na webu děláte, a podvrhují výsledky
vyhledávání. Často byla dlouho neškodná a zezlověla až aktualizací – upozornění na nové
rozšíření je proto nezachytí. Antivir jednou týdně stáhne veřejný seznam identifikátorů
škodlivých rozšíření (projekt chrome-mal-ids, The Privacy Commons Institute, licence CC BY 4.0)
a porovná s ním nainstalovaná rozšíření.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from . import net
from .config import data_dir

log = logging.getLogger(__name__)

SOURCE_URL = ("https://raw.githubusercontent.com/The-Privacy-Commons-Institute/chrome-mal-ids/"
              "master/data/current-list.txt")
SOURCE_LABEL = "chrome-mal-ids (The Privacy Commons Institute, CC BY 4.0)"
UPDATE_DAYS = 7
MAX_DOWNLOAD = 20 * 1024 * 1024
MIN_ENTRIES = 1000
MALICIOUS, DISPUTED = "malicious", "disputed"
_LINE = re.compile(r"^\s*([a-p]{32})\b\s*(?:#\s*(.*))?$")
_TAG = re.compile(r"\[([^\]]+)\]")

TAG_LABELS = {
    "data-theft": "krade data", "credential-theft": "krade hesla", "spyware": "špehuje",
    "adware": "vnucuje reklamy", "browser-hijack": "unáší prohlížeč", "click-fraud": "klikací podvody",
    "session-hijack": "krade přihlášení", "ai-chat-scraper": "čte konverzace s AI",
}


@dataclass
class ExtensionHit:
    browser: str
    profile: str
    id: str
    name: str
    category: str          # malicious / disputed
    listed_name: str = ""  # název ze seznamu
    tags: tuple = ()

    @property
    def label(self) -> str:
        what = ", ".join(TAG_LABELS[t] for t in self.tags if t in TAG_LABELS)
        base = "je na seznamu škodlivých rozšíření" if self.category == MALICIOUS else \
            "je na seznamu podezřelých rozšíření (zdroje se neshodují)"
        return base + (f" – {what}" if what else "")


def parse(text: str) -> dict[str, list]:
    """Seznam „id  # název [značka] [značka]“ → {id: [kategorie, název, [značky]]}."""
    out: dict[str, list] = {}
    for line in text.splitlines():
        m = _LINE.match(line)
        if not m:
            continue
        comment = (m.group(2) or "").strip()
        tags = [t.strip().lower() for t in _TAG.findall(comment)]
        name = _TAG.sub("", comment).strip()
        category = DISPUTED if "divergent" in tags else MALICIOUS
        out[m.group(1)] = [category, name, [t for t in tags if t != "divergent"]]
    return out


class ExtensionList:
    def __init__(self, path: Path | None = None):
        self.path = path or (data_dir() / "malicious_extensions.json")
        self.ids: dict[str, list] = {}
        self.updated = 0.0
        self._lock = threading.Lock()
        self.load()

    def load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.ids = {k: list(v) for k, v in (data.get("ids") or {}).items()}
            self.updated = float(data.get("updated") or 0)
        except (OSError, ValueError, AttributeError):
            self.ids, self.updated = {}, 0.0

    def save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps({"updated": self.updated, "ids": self.ids}, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.path)

    def __len__(self) -> int:
        return len(self.ids)

    def due(self, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        return not self.ids or now - self.updated > UPDATE_DAYS * 86400

    def lookup(self, ext_id: str) -> tuple[str, str, tuple] | None:
        hit = self.ids.get((ext_id or "").strip().lower())
        if not hit:
            return None
        return hit[0], hit[1], tuple(hit[2] if len(hit) > 2 else ())

    def update(self, progress: Callable[[str], None] | None = None, opener=net.urlopen) -> int:
        """Stáhne aktuální seznam; vrátí počet rozšíření."""
        import urllib.request

        if progress:
            progress("Stahuji seznam škodlivých rozšíření prohlížečů…")
        req = urllib.request.Request(SOURCE_URL, headers={"User-Agent": "Antivir"})
        with opener(req, timeout=120) as resp:
            raw = resp.read(MAX_DOWNLOAD + 1)
        if len(raw) > MAX_DOWNLOAD:
            raise ValueError("seznam rozšíření je neočekávaně velký")
        ids = parse(raw.decode("utf-8", errors="replace"))
        if len(ids) < MIN_ENTRIES:
            raise ValueError(f"seznam rozšíření je neúplný ({len(ids)} položek)")
        with self._lock:
            self.ids = ids
            self.updated = time.time()
            self.save()
        log.info("Seznam škodlivých rozšíření aktualizován: %d", len(ids))
        return len(ids)


_shared: ExtensionList | None = None
_shared_lock = threading.Lock()


def shared() -> ExtensionList:
    """Společná instance seznamu (jádro, stránka prohlížečů i hlídač systému vidí stejná data)."""
    global _shared
    with _shared_lock:
        if _shared is None:
            _shared = ExtensionList()
        return _shared


def mark(elist: ExtensionList, extensions: list) -> int:
    """Označí rozšíření (hijack.Extension) ze seznamu jako nebezpečná; vrátí počet nalezených."""
    found = 0
    for e in extensions:
        hit = elist.lookup(e.id) if len(elist) else None
        if not hit:
            continue
        category, listed, tags = hit
        label = ExtensionHit(e.browser, e.profile, e.id, e.name, category, listed, tags).label
        e.listed = category
        e.risk = "bad"
        if label not in e.reasons:
            e.reasons.insert(0, label)
        found += 1
    return found


def check_extensions(elist: ExtensionList, extensions: list) -> list[ExtensionHit]:
    """Nainstalovaná rozšíření (hijack.Extension) ze seznamu škodlivých."""
    hits = []
    for e in extensions:
        found = elist.lookup(e.id)
        if found:
            category, listed, tags = found
            hits.append(ExtensionHit(e.browser, e.profile, e.id, e.name, category, listed, tags))
    return hits


def check_installed(elist: ExtensionList) -> list[ExtensionHit]:
    from . import hijack

    if not len(elist):
        return []
    return check_extensions(elist, hijack.list_extensions())
