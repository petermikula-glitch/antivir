"""Aktualizace databáze signatur z MalwareBazaar (abuse.ch)."""

from __future__ import annotations

import csv
import io
import logging
import re
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Callable, Iterator

from . import __version__
from .signatures import SignatureDB

log = logging.getLogger(__name__)

RECENT_URL = "https://bazaar.abuse.ch/export/csv/recent/"
FULL_URL = "https://bazaar.abuse.ch/export/csv/full/"
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")

ProgressFn = Callable[[str], None]


def short_error(exc: Exception) -> str:
    """Stručný popis síťové chyby pro uživatele."""
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP {exc.code}"
    if isinstance(exc, urllib.error.URLError):
        reason = str(exc.reason)
        if "403" in reason:
            return "přístup odmítnut (403)"
        return "server nedostupný – " + reason[:80]
    return str(exc)[:160]


def _download(url: str, dest: Path, auth_key: str = "", progress: ProgressFn | None = None) -> None:
    headers = {"User-Agent": f"Antivir/{__version__}"}
    if auth_key:
        headers["Auth-Key"] = auth_key
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as resp, open(dest, "wb") as out:
        total = int(resp.headers.get("Content-Length") or 0)
        done = 0
        last = 0.0
        while True:
            chunk = resp.read(256 * 1024)
            if not chunk:
                break
            out.write(chunk)
            done += len(chunk)
            if progress and time.monotonic() - last > 0.3:
                last = time.monotonic()
                mb = done / 1024 / 1024
                progress(f"Stahuji… {mb:.1f} MB" + (f" z {total / 1024 / 1024:.1f} MB" if total else ""))


def _lines(path: Path) -> Iterator[str]:
    with open(path, "rb") as fh:
        head = fh.read(4)
    if head == b"PK\x03\x04":
        with zipfile.ZipFile(path) as zf:
            for name in zf.namelist():
                with zf.open(name) as member:
                    yield from io.TextIOWrapper(member, encoding="utf-8", errors="ignore")
    else:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            yield from fh


def parse_bazaar_csv(lines: Iterator[str]) -> Iterator[tuple[str, str]]:
    """Formát: first_seen, sha256, md5, sha1, reporter, file_name, file_type, mime, signature, …"""
    data = (line for line in lines if line.strip() and not line.lstrip().startswith("#"))
    for row in csv.reader(data, skipinitialspace=True):
        sha = next((c.strip() for c in row[:3] if HEX64.match(c.strip())), None)
        if not sha:
            continue
        name = row[8].strip() if len(row) > 8 else ""
        if not name or name.lower() in ("n/a", "null", "none"):
            ftype = row[6].strip() if len(row) > 6 else ""
            name = f"Malware ({ftype})" if ftype and ftype.lower() != "n/a" else "Malware"
        yield sha.lower(), f"{name} [MalwareBazaar]"


def update_signatures(
    sigdb: SignatureDB,
    full: bool = False,
    auth_key: str = "",
    progress: ProgressFn | None = None,
) -> int:
    """Stáhne a importuje signatury. Vrací počet nově přidaných otisků."""
    url = FULL_URL if full else RECENT_URL
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp) / "bazaar.dat"
        if progress:
            progress("Připojuji se k MalwareBazaar…")
        _download(url, dest, auth_key, progress)
        if progress:
            progress("Importuji signatury…")
        added = sigdb.add_many(parse_bazaar_csv(_lines(dest)))
    sigdb.set_meta("last_update", time.strftime("%Y-%m-%d %H:%M:%S"))
    log.info("Aktualizace dokončena: přidáno %d nových signatur", added)
    return added


def update_network_lists(blocklist, auth_key: str = "", progress: ProgressFn | None = None) -> int:
    """Aktualizuje seznamy nebezpečných IP adres a domén pro síťový štít."""
    return blocklist.update(lambda url, dest: _download(url, dest, auth_key), progress)
