"""Druhý názor od Microsoft Defenderu (MpCmdRun.exe), pokud je v systému k dispozici."""

from __future__ import annotations

import glob
import logging
import os
import re
import subprocess
from functools import lru_cache
from pathlib import Path

from .config import IS_WINDOWS

log = logging.getLogger(__name__)

THREAT_RE = re.compile(r"Threat\s*:\s*(.+)", re.I)


@lru_cache(maxsize=1)
def find_mpcmdrun() -> str | None:
    if not IS_WINDOWS:
        return None
    candidates: list[str] = []
    programdata = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
    platform = glob.glob(os.path.join(programdata, "Microsoft", "Windows Defender", "Platform", "*", "MpCmdRun.exe"))

    def version_key(p: str):
        ver = Path(p).parent.name.split("-")[0]
        return tuple(int(x) if x.isdigit() else 0 for x in ver.split("."))

    candidates += sorted(platform, key=version_key, reverse=True)
    programfiles = os.environ.get("ProgramFiles", r"C:\Program Files")
    candidates.append(os.path.join(programfiles, "Windows Defender", "MpCmdRun.exe"))
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


def available() -> bool:
    return find_mpcmdrun() is not None


def scan_file(path: str, timeout: int = 120) -> tuple[bool | None, str | None]:
    """Vrací (nalezena_hrozba, název). None znamená, že sken neproběhl."""
    exe = find_mpcmdrun()
    if not exe:
        return None, None
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            [exe, "-Scan", "-ScanType", "3", "-File", path, "-DisableRemediation"],
            capture_output=True,
            timeout=timeout,
            creationflags=flags,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        log.debug("Defender sken selhal: %s", exc)
        return None, None
    if proc.returncode == 0:
        return False, None
    if proc.returncode == 2:
        out = proc.stdout.decode("utf-8", errors="ignore")
        m = THREAT_RE.search(out)
        return True, (m.group(1).strip() if m else "hrozba nalezena")
    return None, None
