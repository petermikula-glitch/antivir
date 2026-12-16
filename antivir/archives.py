"""Čtení obsahu archivů a obrazů disků pro skener: ZIP, 7z, ISO (ISO 9660 / Joliet / UDF)
a ve Windows 11 i RAR (přes vestavěný tar.exe, který používá knihovnu libarchive).

Malware se často posílá zabalený (zvlášť v ISO/IMG a 7z), protože tím obchází část
ochrany Windows. Všechno se čte do paměti s limity velikosti a počtu souborů, takže
„archivní bomba“ nezaplní disk ani paměť. Zaheslované archivy přečíst nejdou – vrátí
se jen jejich seznam souborů (bez obsahu)."""

from __future__ import annotations

import io
import logging
import os
import shutil
import subprocess
import time
import zipfile
from dataclasses import dataclass
from typing import Iterator

from .config import IS_WINDOWS

log = logging.getLogger(__name__)

ZIP, SEVENZIP, ISO, RAR = "zip", "7z", "iso", "rar"
KIND_NAMES = {ZIP: "ZIP", SEVENZIP: "7z", ISO: "obraz disku", RAR: "RAR"}
MAX_MEMBERS = 2000
MAX_TOTAL = 400 * 1024 * 1024  # celkem rozbaleno z jednoho archivu
RAR_DEADLINE = 120  # s – RAR se čte souborem po souboru (každý zvlášť přes tar), u velkých archivů to trvá


@dataclass
class Member:
    name: str
    data: bytes | None  # None = obsah nelze přečíst (zaheslováno, příliš velké)
    size: int = 0


def kind_of(data: bytes) -> str | None:
    """Druh archivu podle hlavičky (ne podle přípony – ta může lhát)."""
    if data[:4] == b"PK\x03\x04":
        return ZIP
    if data[:6] == b"7z\xbc\xaf\x27\x1c":
        return SEVENZIP
    if data[:7] in (b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01"):
        return RAR
    for off in (0x8001, 0x8801, 0x9001):
        if data[off:off + 5] == b"CD001":
            return ISO
    if b"NSR02" in data[0x8000:0x10000] or b"NSR03" in data[0x8000:0x10000]:
        return ISO  # čisté UDF
    return None


def members(kind: str, data: bytes, path: str = "", max_member: int = 100 * 1024 * 1024) -> Iterator[Member]:
    """Soubory v archivu. Chyby formátu se tiše ukončí (poškozený archiv = nic k prohlédnutí)."""
    reader = {ZIP: _zip, SEVENZIP: _sevenzip, ISO: _iso, RAR: _rar}.get(kind)
    if reader is None:
        return
    total = 0
    try:
        for i, m in enumerate(reader(data, path, max_member)):
            if i >= MAX_MEMBERS:
                break
            if m.data is not None:
                total += len(m.data)
                if total > MAX_TOTAL:
                    break
            yield m
    except Exception as exc:  # poškozený nebo neobvyklý archiv
        log.debug("Archiv %s (%s) nelze přečíst: %s", path, kind, exc)


# ---------------------------------------------------------------------- ZIP
def _zip(data: bytes, path: str, max_member: int) -> Iterator[Member]:
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            if info.flag_bits & 0x1 or info.file_size > max_member:
                yield Member(info.filename, None, info.file_size)
                continue
            try:
                yield Member(info.filename, zf.read(info), info.file_size)
            except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError, EOFError):
                yield Member(info.filename, None, info.file_size)


# ----------------------------------------------------------------------- 7z
def _sevenzip(data: bytes, path: str, max_member: int) -> Iterator[Member]:
    try:
        import py7zr
        from py7zr.io import BytesIOFactory
    except ImportError:  # pragma: no cover - balíček je v požadavcích
        return
    with py7zr.SevenZipFile(io.BytesIO(data), mode="r") as zf:
        infos = [i for i in zf.list() if not i.is_directory][:MAX_MEMBERS]
        if zf.needs_password():
            for info in infos:
                yield Member(info.filename, None, info.uncompressed or 0)
            return
        wanted, total = [], 0
        for info in infos:
            size = info.uncompressed or 0
            if size > max_member or total + size > MAX_TOTAL:
                yield Member(info.filename, None, size)
                continue
            total += size
            wanted.append(info)
        if not wanted:
            return
        factory = BytesIOFactory(max_member + 1)
        zf.reset()
        zf.extract(targets=[i.filename for i in wanted], factory=factory)
        for info in wanted:
            try:
                buf = factory.get(info.filename)
            except KeyError:
                yield Member(info.filename, None, info.uncompressed or 0)
                continue
            buf.seek(0)
            yield Member(info.filename, buf.read(), info.uncompressed or 0)


# ---------------------------------------------------------------------- ISO
def _iso(data: bytes, path: str, max_member: int) -> Iterator[Member]:
    try:
        import pycdlib
    except ImportError:  # pragma: no cover
        return
    iso = pycdlib.PyCdlib()
    iso.open_fp(io.BytesIO(data))
    try:
        if iso.has_udf():
            facade, key = iso.get_udf_facade(), "udf_path"
        elif iso.has_joliet():
            facade, key = iso.get_joliet_facade(), "joliet_path"
        elif iso.has_rock_ridge():
            facade, key = iso.get_rock_ridge_facade(), "rr_path"
        else:
            facade, key = iso.get_iso9660_facade(), "iso_path"
        for root, _dirs, files in iso.walk(**{key: "/"}):
            for name in files:
                full = root.rstrip("/") + "/" + name
                record = facade.get_record(full)
                size = int(getattr(record, "get_data_length", lambda: 0)() or 0)
                shown = full.lstrip("/")
                if key == "iso_path":
                    shown = shown.split(";")[0]
                if size > max_member:
                    yield Member(shown, None, size)
                    continue
                out = io.BytesIO()
                facade.get_file_from_iso_fp(out, full)
                yield Member(shown, out.getvalue(), size)
    finally:
        iso.close()


# ---------------------------------------------------------------------- RAR
def tar_program() -> str | None:
    """tar.exe z Windows 10/11 (libarchive) umí číst RAR; jinde se RAR nečte."""
    if not IS_WINDOWS:
        return None
    system = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "tar.exe")
    return system if os.path.isfile(system) else shutil.which("tar")


def _rar(data: bytes, path: str, max_member: int, tar: str | None = None) -> Iterator[Member]:
    tar = tar or tar_program()
    if not tar or not path or not os.path.isfile(path):
        return
    yield from read_with_tar(tar, path, max_member)


def read_with_tar(tar: str, path: str, max_member: int, timeout: int = 60) -> Iterator[Member]:
    """Obsah archivu přes program tar (každý soubor zvlášť na standardní výstup, s limitem)."""
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    listing = subprocess.run([tar, "-tf", path], capture_output=True, timeout=timeout,
                             stdin=subprocess.DEVNULL, creationflags=flags)
    if listing.returncode != 0:
        return
    names = [n for n in listing.stdout.decode("utf-8", "replace").splitlines() if n and not n.endswith("/")]
    deadline = time.monotonic() + RAR_DEADLINE
    for name in names[:MAX_MEMBERS]:
        if time.monotonic() > deadline:
            log.info("Archiv %s: čtení přerušeno po %d s (zbytek obsahu nezkontrolován)", path, RAR_DEADLINE)
            return
        if any(c in name for c in "*?[") or name.startswith("-"):
            yield Member(name, None)  # tar by název bral jako vzor
            continue
        proc = subprocess.Popen([tar, "-xOf", path, name], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                stdin=subprocess.DEVNULL, creationflags=flags)
        try:
            content = proc.stdout.read(max_member + 1)
            truncated = len(content) > max_member
            if truncated:
                proc.kill()
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            truncated = True
        finally:
            proc.stdout.close()
        if truncated or proc.returncode != 0:
            yield Member(name, None, len(content))  # příliš velké, zaheslované nebo poškozené
        else:
            yield Member(name, content, len(content))
