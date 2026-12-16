"""Aktualizace databáze signatur z MalwareBazaar (abuse.ch)."""

from __future__ import annotations

import csv
import io
import logging
import re
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Callable, Iterator

from . import __version__, net
from .signatures import SignatureDB

log = logging.getLogger(__name__)

# Od podzimu 2026 abuse.ch staré exporty bez klíče zrušil (odpovídají 410 Gone).
# Nové exporty vyžadují bezplatný Auth-Key (auth.abuse.ch), který je součástí adresy.
API_HOSTS = {
    "bazaar": "https://mb-api.abuse.ch",
    "threatfox": "https://threatfox-api.abuse.ch",
    "urlhaus": "https://urlhaus-api.abuse.ch",
}
FULL_CANDIDATES = ("full.csv.zip", "full.zip")
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
KEY_HINT = "chybí Auth-Key – získáte ho zdarma na auth.abuse.ch a vložíte v Aktualizace → Databáze virů"


class AuthKeyMissing(RuntimeError):
    pass


def export_url(service: str, auth_key: str, name: str = "recent.csv") -> str:
    """Adresa exportu abuse.ch, klíč je součástí cesty."""
    return f"{API_HOSTS[service]}/v2/files/exports/{urllib.parse.quote(auth_key.strip(), safe='')}/{name}"


def require_key(auth_key: str) -> str:
    key = (auth_key or "").strip()
    if not key:
        raise AuthKeyMissing(KEY_HINT)
    return key

ProgressFn = Callable[[str], None]


def short_error(exc: Exception) -> str:
    """Stručný popis síťové chyby pro uživatele."""
    if isinstance(exc, AuthKeyMissing):
        return str(exc)
    if isinstance(exc, urllib.error.HTTPError):
        if exc.code in (401, 403):
            return f"neplatný nebo neaktivní Auth-Key (HTTP {exc.code})"
        if exc.code == 410:
            return "zdroj byl zrušen (HTTP 410) – aktualizujte Antivir"
    return net.describe(exc)


def _download(url: str, dest: Path, auth_key: str = "", progress: ProgressFn | None = None) -> None:
    """Stáhne soubor; při přerušeném spojení to zkusí až třikrát."""
    net.retry(lambda: _download_once(url, dest, auth_key, progress))


def _download_once(url: str, dest: Path, auth_key: str = "", progress: ProgressFn | None = None) -> None:
    headers = {"User-Agent": f"Antivir/{__version__}"}
    if auth_key:
        headers["Auth-Key"] = auth_key
    req = urllib.request.Request(url, headers=headers)
    with net.urlopen(req, timeout=60) as resp, open(dest, "wb") as out:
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


_IDENT = re.compile(r"^[a-z][a-z0-9_ ]*$")
EMPTY = ("", "n/a", "null", "none")


def _header(cells: list[str]) -> list[str] | None:
    cols = [c.strip().strip('"').strip().lower() for c in cells]
    if len(cols) >= 3 and all(_IDENT.match(c) for c in cols if c) and sum(1 for c in cols if c) >= 3:
        return cols
    return None


def csv_records(lines) -> Iterator[tuple[list[str] | None, list[str]]]:
    """Řádky CSV z abuse.ch: (záhlaví nebo None, buňky). Záhlaví bývá v komentáři „# "a","b",…“
    nebo na prvním řádku; formát se v minulosti měnil, proto se sloupce hledají podle názvu."""
    header: list[str] | None = None
    for line in lines:
        text = line.strip()
        if not text:
            continue
        if text.startswith("#"):
            body = text.lstrip("#").strip()
            if body.count(",") >= 2:
                try:
                    cand = _header(next(csv.reader([body], skipinitialspace=True)))
                except (csv.Error, StopIteration):
                    cand = None
                if cand:
                    header = cand
            continue
        try:
            row = [c.strip() for c in next(csv.reader([text], skipinitialspace=True))]
        except (csv.Error, StopIteration):
            continue
        if header is None and _header(row) and not any(HEX64.match(c) or "://" in c for c in row):
            header = _header(row)
            continue
        yield header, row


def col(header: list[str] | None, row: list[str], *names: str) -> str:
    if not header:
        return ""
    for n in names:
        if n in header:
            i = header.index(n)
            if i < len(row):
                return row[i].strip()
    return ""


def parse_bazaar_csv(lines: Iterator[str]) -> Iterator[tuple[str, str]]:
    """Formát: first_seen, sha256, md5, sha1, reporter, file_name, file_type, mime, signature, …"""
    for header, row in csv_records(lines):
        sha = col(header, row, "sha256_hash", "sha256")
        if not HEX64.match(sha):
            sha = next((c for c in row[:3] if HEX64.match(c)), "")
            if not sha:
                continue
        if header and "signature" in header:
            name = col(header, row, "signature")
            ftype = col(header, row, "file_type_guess", "file_type")
        else:
            name = row[8] if len(row) > 8 else ""
            ftype = row[6] if len(row) > 6 else ""
        if name.lower() in EMPTY:
            name = f"Malware ({ftype})" if ftype.lower() not in EMPTY else "Malware"
        yield sha.lower(), f"{name} [MalwareBazaar]"


def update_signatures(
    sigdb: SignatureDB,
    full: bool = False,
    auth_key: str = "",
    progress: ProgressFn | None = None,
) -> int:
    """Stáhne a importuje signatury. Vrací počet nově přidaných otisků."""
    key = require_key(auth_key)
    names = (*FULL_CANDIDATES, "recent.csv") if full else ("recent.csv",)
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp) / "bazaar.dat"
        if progress:
            progress("Připojuji se k MalwareBazaar…")
        for n, name in enumerate(names):
            try:
                _download(export_url("bazaar", key, name), dest, key, progress)
                break
            except urllib.error.HTTPError as exc:
                if n == len(names) - 1 or exc.code not in (404, 410):
                    raise
                log.info("MalwareBazaar: export %s není k dispozici (HTTP %d), zkouším další", name, exc.code)
        if progress:
            progress("Importuji signatury…")
        added = sigdb.add_many(parse_bazaar_csv(_lines(dest)))
    sigdb.set_meta("last_update", time.strftime("%Y-%m-%d %H:%M:%S"))
    log.info("Aktualizace dokončena: přidáno %d nových signatur", added)
    return added


def update_network_lists(blocklist, auth_key: str = "", progress: ProgressFn | None = None,
                         sigdb: SignatureDB | None = None) -> int:
    """Aktualizuje seznamy nebezpečných IP adres a domén pro síťový štít.

    Otisky malwaru z ThreatFoxu se zároveň přidají do databáze virů (`blocklist.hashes_added`)."""
    key = (auth_key or "").strip()
    blocklist.hashes_added = 0
    try:
        return blocklist.update(lambda url, dest: _download(url, dest, key), progress, auth_key=key)
    finally:
        hashes = getattr(blocklist, "hashes", None)
        if sigdb is not None and hashes:
            blocklist.hashes_added = sigdb.add_many(hashes)
            log.info("ThreatFox: přidáno %d otisků malwaru", blocklist.hashes_added)
