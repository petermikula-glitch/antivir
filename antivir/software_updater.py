"""Aktualizace aplikací pomocí Správce balíčků Windows (winget)."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass

from .config import IS_WINDOWS
from .winutil import NO_WINDOW

SOURCES = ("winget", "msstore")


@dataclass
class AppUpdate:
    name: str
    id: str
    version: str
    available: str
    source: str

    @property
    def id_complete(self) -> bool:
        return not self.id.endswith("…")


def winget_path() -> str | None:
    return shutil.which("winget") if IS_WINDOWS else None


def parse_winget_upgrade(text: str) -> list[AppUpdate]:
    """Rozparsuje tabulku z `winget upgrade` (nezávisle na jazyku hlaviček)."""
    lines = [ln.split("\r")[-1].rstrip() for ln in text.splitlines()]
    updates: list[AppUpdate] = []
    in_table = False
    for line in lines:
        stripped = line.strip()
        if stripped and set(stripped) <= {"-", "─"} and len(stripped) > 10:
            in_table = True
            continue
        if not in_table or not stripped:
            continue
        tokens = stripped.split()
        if len(tokens) < 5 or tokens[-1] not in SOURCES:
            continue
        source = tokens[-1]
        available = tokens[-2]
        i = len(tokens) - 3
        version = tokens[i]
        if i - 1 >= 0 and tokens[i - 1] in ("<", ">"):
            version = tokens[i - 1] + " " + version
            i -= 1
        if i - 1 < 1:
            continue
        app_id = tokens[i - 1]
        name = " ".join(tokens[: i - 1])
        updates.append(AppUpdate(name, app_id, version, available, source))
    return updates


def list_updates(timeout: int = 180) -> list[AppUpdate]:
    exe = winget_path()
    if not exe:
        raise RuntimeError("Správce balíčků winget není nainstalován (aplikace „Instalační služba aplikace“ z Microsoft Store).")
    proc = subprocess.run(
        [exe, "upgrade", "--include-unknown", "--accept-source-agreements"],
        capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout, creationflags=NO_WINDOW,
    )
    return parse_winget_upgrade(proc.stdout.decode("utf-8", errors="replace"))


def upgrade(ids: list[str] | None = None) -> subprocess.Popen | None:
    """Spustí aktualizaci ve viditelném okně (uživatel vidí průběh a případné dotazy UAC)."""
    exe = winget_path()
    if not exe:
        return None
    common = ["--accept-package-agreements", "--accept-source-agreements", "--silent"]
    if ids:
        cmds = " & ".join(f'"{exe}" upgrade --id "{i}" --exact ' + " ".join(common) for i in ids)
    else:
        cmds = f'"{exe}" upgrade --all --include-unknown ' + " ".join(common)
    flags = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
    return subprocess.Popen(
        ["cmd.exe", "/c", f"title Antivir - aktualizace aplikací & {cmds} & echo. & pause"],
        creationflags=flags,
    )
