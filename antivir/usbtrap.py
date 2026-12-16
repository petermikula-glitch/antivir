"""Past se zástupci na flash discích (Raspberry Robin, „shortcut virus“).

Červ skryje složky a soubory na disku a místo nich vytvoří zástupce se stejným názvem.
Kdo na „složku“ klikne, spustí malware (cmd, msiexec, rundll32, wscript…) a teprve pak se
mu otevře skutečná složka – nic nepozná. Modul takové zástupce najde, smaže je a skryté
složky znovu zobrazí.
"""

from __future__ import annotations

import logging
import os
import struct
from dataclasses import dataclass
from typing import Callable

log = logging.getLogger(__name__)

FILE_ATTRIBUTE_HIDDEN = 0x2
FILE_ATTRIBUTE_SYSTEM = 0x4
LNK_MAGIC = b"L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F"
RUNNERS = ("cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "regsvr32.exe", "wscript.exe", "cscript.exe",
           "mshta.exe", "msiexec.exe", "conhost.exe", "forfiles.exe", "explorer.exe", "schtasks.exe", "certutil.exe")
SCRIPT_EXT = (".exe", ".dll", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".bat", ".cmd", ".ps1", ".hta", ".scr",
              ".msi", ".lnk", ".bin", ".dat", ".tmp", ".cpl")


# ------------------------------------------------------------ zástupce .lnk
@dataclass
class Shortcut:
    target: str = ""
    args: str = ""
    workdir: str = ""
    icon: str = ""


def parse_lnk(data: bytes) -> Shortcut | None:
    """Minimální čtení zástupce Windows (MS-SHLLINK): cíl, parametry, pracovní složka, ikona."""
    if len(data) < 76 or data[:20] != LNK_MAGIC:
        return None
    flags = struct.unpack_from("<I", data, 20)[0]
    pos = 76
    sc = Shortcut()
    try:
        if flags & 0x1:  # HasLinkTargetIDList
            pos += 2 + struct.unpack_from("<H", data, pos)[0]
        if flags & 0x2:  # HasLinkInfo
            size = struct.unpack_from("<I", data, pos)[0]
            info = data[pos:pos + size]
            hdr = struct.unpack_from("<I", info, 4)[0]
            local_off = struct.unpack_from("<I", info, 16)[0]
            suffix_off = struct.unpack_from("<I", info, 24)[0]
            base = info[local_off:info.index(b"\0", local_off)].decode("mbcs" if os.name == "nt" else "latin-1",
                                                                       "replace") if local_off else ""
            if hdr >= 0x24:
                uoff = struct.unpack_from("<I", info, 28)[0]
                if uoff:
                    end = uoff
                    while end + 1 < len(info) and info[end:end + 2] != b"\0\0":
                        end += 2
                    base = info[uoff:end].decode("utf-16-le", "replace")
            suffix = info[suffix_off:info.index(b"\0", suffix_off)].decode("latin-1", "replace") if suffix_off else ""
            sc.target = base + suffix
            pos += size
        unicode = bool(flags & 0x80)
        strings = []
        for bit in (0x4, 0x8, 0x10, 0x20, 0x40):  # name, relative path, working dir, arguments, icon
            if not flags & bit:
                strings.append("")
                continue
            count = struct.unpack_from("<H", data, pos)[0]
            pos += 2
            n = count * 2 if unicode else count
            raw = data[pos:pos + n]
            pos += n
            strings.append(raw.decode("utf-16-le" if unicode else "latin-1", "replace"))
        _name, rel, sc.workdir, sc.args, sc.icon = strings
        if not sc.target and rel:
            sc.target = rel
    except (struct.error, ValueError, IndexError):
        return sc if sc.target else None
    return sc


def runner_of(sc: Shortcut) -> str:
    return (sc.target or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


# --------------------------------------------------------------- kontrola disku
@dataclass
class Trap:
    shortcut: str          # cesta k zástupci
    target: str
    args: str
    reason: str
    hidden_item: str = ""  # skrytá složka/soubor, za který se zástupce vydává


def _attrs(path: str) -> int:
    try:
        return getattr(os.stat(path, follow_symlinks=False), "st_file_attributes", 0)
    except OSError:
        return 0


def inspect_drive(root: str, attrs: Callable[[str], int] = _attrs, max_items: int = 500) -> list[Trap]:
    """Kořen (a první úroveň) vyměnitelného disku: zástupci, kteří spouštějí příkazy, nebo se vydávají
    za skryté složky."""
    try:
        names = os.listdir(root)[:max_items]
    except OSError:
        return []
    hidden = {}
    for n in names:
        full = os.path.join(root, n)
        if attrs(full) & FILE_ATTRIBUTE_HIDDEN:
            hidden[os.path.splitext(n)[0].lower()] = full
            hidden[n.lower()] = full
    traps = []
    for n in names:
        if not n.lower().endswith(".lnk"):
            continue
        full = os.path.join(root, n)
        try:
            with open(full, "rb") as fh:
                sc = parse_lnk(fh.read(64 * 1024))
        except OSError:
            continue
        if sc is None:
            continue
        runner = runner_of(sc)
        stem = n[:-4].lower()
        twin = hidden.get(stem) or hidden.get(stem.rsplit(".", 1)[0])
        args = sc.args.lower()
        drive_ref = any(e in args for e in SCRIPT_EXT) or ".." in args or "%~d" in args or "\\\\" in args
        reason = ""
        if runner in RUNNERS and (twin or drive_ref or runner != "explorer.exe"):
            reason = f"zástupce spouští {runner}"
            if twin:
                reason += f" a vydává se za skrytou položku „{os.path.basename(twin)}“"
        elif twin and runner and not sc.target.lower().startswith(root[:2].lower()):
            reason = f"zástupce se vydává za skrytou položku „{os.path.basename(twin)}“ a míří mimo disk"
        if reason:
            traps.append(Trap(full, sc.target, sc.args, reason, twin or ""))
    return traps


def hidden_items(root: str, attrs: Callable[[str], int] = _attrs) -> list[str]:
    """Skryté složky a soubory v kořeni disku (kromě systémových složek Windows)."""
    skip = {"system volume information", "$recycle.bin", "recycler", "autorun.inf", "desktop.ini"}
    out = []
    try:
        for n in os.listdir(root):
            full = os.path.join(root, n)
            if n.lower() not in skip and attrs(full) & FILE_ATTRIBUTE_HIDDEN:
                out.append(full)
    except OSError:
        pass
    return out


def unhide(path: str) -> bool:
    """Zruší atributy Skrytý a Systémový (jako „attrib -h -s“)."""
    if os.name != "nt":
        return False
    import ctypes

    k = ctypes.windll.kernel32
    k.GetFileAttributesW.restype = ctypes.c_uint32
    a = k.GetFileAttributesW(str(path))
    if a == 0xFFFFFFFF:
        return False
    return bool(k.SetFileAttributesW(str(path), a & ~(FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)))


def fix(root: str, traps: list[Trap], quarantine=None) -> tuple[int, int]:
    """Zástupce přesune do karantény (nebo smaže) a zobrazí skryté složky. Vrátí (zástupci, složky)."""
    removed = 0
    for t in traps:
        try:
            if quarantine is not None:
                quarantine.add(t.shortcut, f"Past se zástupcem na flash disku – {t.reason}")
            else:
                os.remove(t.shortcut)
            removed += 1
        except OSError as exc:
            log.error("Zástupce %s nelze odstranit: %s", t.shortcut, exc)
    shown = sum(1 for p in {t.hidden_item for t in traps if t.hidden_item} | set(hidden_items(root)) if unhide(p))
    log.info("USB %s: odstraněno zástupců %d, zobrazeno položek %d", root, removed, shown)
    return removed, shown
