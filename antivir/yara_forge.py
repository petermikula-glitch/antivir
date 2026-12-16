"""Aktualizace komunitních YARA pravidel z projektu YARA Forge (balíček „core“).

YARA Forge každý týden sestavuje kvalitní pravidla z desítek veřejných zdrojů a
filtruje je podle kvality a chybovosti. Balíček „core“ je určen pro nasazení
s minimem falešných poplachů.
"""

from __future__ import annotations

import io
import logging
import os
import re
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Callable

from . import __version__, net
from .config import data_dir

log = logging.getLogger(__name__)

URL = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
RULE_FILE = "yara-forge-core.yar"
UPDATE_DAYS = 7
MAX_SIZE = 100 * 1024 * 1024


def forge_dir() -> Path:
    path = data_dir() / "rules_forge"
    path.mkdir(parents=True, exist_ok=True)
    return path


def info(path: Path | None = None) -> dict:
    """{'date': 'RRRR-MM-DD', 'rules': počet} z hlavičky staženého souboru."""
    path = path or forge_dir() / RULE_FILE
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            head = fh.read(3000)
    except OSError:
        return {}
    out = {}
    m = re.search(r"Creation Date:\s*(\d{4}-\d{2}-\d{2})", head)
    if m:
        out["date"] = m.group(1)
    m = re.search(r"Number of Rules:\s*(\d+)", head)
    if m:
        out["rules"] = int(m.group(1))
    return out


def extract_rules(zip_bytes: bytes) -> bytes:
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        names = [n for n in zf.namelist() if n.lower().endswith((".yar", ".yara"))]
        if not names:
            raise ValueError("archiv neobsahuje YARA pravidla")
        member = zf.getinfo(names[0])
        if member.file_size > MAX_SIZE:
            raise ValueError("soubor s pravidly je podezřele velký")
        return zf.read(member)


def _fetch(opener) -> bytes:
    req = urllib.request.Request(URL, headers={"User-Agent": f"Antivir/{__version__}"})
    buf = io.BytesIO()
    with opener(req, timeout=120) as resp:
        while True:  # po částech – jedno velké čtení na Windows selhávalo (chyba 22)
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            buf.write(chunk)
            if buf.tell() > MAX_SIZE:
                raise ValueError("stažený soubor je příliš velký")
    return buf.getvalue()


def update(progress: Callable[[str], None] | None = None, opener=net.urlopen,
           validate: Callable[[str], None] | None = None) -> dict:
    """Stáhne, ověří (kompilací) a nainstaluje pravidla. Vrací info()."""
    if progress:
        progress("Stahuji pravidla YARA Forge…")
    data = net.retry(lambda: _fetch(opener))
    rules = extract_rules(data)
    folder = forge_dir()
    fd, tmp = tempfile.mkstemp(suffix=".yar", dir=folder)
    with os.fdopen(fd, "wb") as fh:
        fh.write(rules)
    try:
        if validate is None:
            import yara  # type: ignore

            def validate(p):
                yara.compile(filepath=p)
        if progress:
            progress("Ověřuji pravidla YARA Forge…")
        validate(tmp)
        os.replace(tmp, folder / RULE_FILE)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    result = info()
    log.info("YARA Forge aktualizován: %s pravidel z %s", result.get("rules"), result.get("date"))
    return result


def due(last: float | None, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    return not last or now - float(last) > UPDATE_DAYS * 86400
