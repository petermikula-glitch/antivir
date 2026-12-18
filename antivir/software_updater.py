"""Aktualizace aplikací pomocí Správce balíčků Windows (winget)."""

from __future__ import annotations

import re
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


# ID balíčku: „Vydavatel.Balíček“ (s písmenem, ne číslo verze) nebo ID z Microsoft Store (např. 9NBLGGH4NNS1).
_ID_RE = re.compile(r"^(?=[^.]*[A-Za-z])[A-Za-z0-9][\w+-]*(?:\.[\w+-]+)+…?$|^(?=.*\d)(?=.*[A-Z])[0-9A-Z]{10,16}$|^[\w.+-]+…$")


def _is_id(token: str) -> bool:
    return bool(_ID_RE.match(token)) and not re.match(r"^v?\d+(\.\d+)+$", token)


def parse_winget_upgrade(text: str) -> list[AppUpdate]:
    """Rozparsuje tabulku z `winget upgrade` (nezávisle na jazyku hlaviček).

    Sloupce: Název, ID, Verze, Dostupné, Zdroj. Název i verze mohou obsahovat mezery
    („17.14.23 (November 2025)“, „< 3.15.2“), proto se ID hledá podle tvaru zprava."""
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
        source, available = tokens[-1], tokens[-2]
        idx = next((i for i in range(len(tokens) - 3, 0, -1) if _is_id(tokens[i])), None)
        if idx is None:
            continue
        version = " ".join(tokens[idx + 1:-2])
        if not version:
            continue
        updates.append(AppUpdate(" ".join(tokens[:idx]), tokens[idx], version, available, source))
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


def upgrade_command(exe: str, ids: list | None = None) -> str:
    """Celý příkazový řádek pro cmd.exe. Skládá se ručně: subprocess by vnitřní uvozovky zapsal
    jako \\" (pravidla programů v C), kterým cmd.exe nerozumí – hlásil pak, že příkaz „\\"…winget.EXE\\"“
    nezná. S přepínačem /s cmd.exe odstraní jen první a poslední uvozovku a zbytek provede doslova."""
    common = "--accept-package-agreements --accept-source-agreements --silent"
    if ids:
        parts = []
        for item in ids:
            pkg, src = (item.id, item.source) if isinstance(item, AppUpdate) else (item, "")
            if not re.fullmatch(r"[\w.+-]+", pkg or ""):  # ID z výstupu wingetu; nic, co by cmd.exe vykládal
                continue
            parts.append(f'"{exe}" upgrade --id "{pkg}" --exact ' + (f"--source {src} " if src in SOURCES else "")
                         + common)
        cmds = " & ".join(parts) or "echo Žádná aplikace k aktualizaci."
    else:
        cmds = f'"{exe}" upgrade --all --include-unknown {common}'
    return f'cmd.exe /s /c "title Antivir - aktualizace aplikací & {cmds} & echo. & pause"'


def upgrade(ids: list | None = None) -> subprocess.Popen | None:
    """Spustí aktualizaci ve viditelném okně (uživatel vidí průběh a případné dotazy UAC)."""
    exe = winget_path()
    if not exe:
        return None
    flags = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
    # Řetězec, ne seznam: ve Windows ho Popen předá beze změny (viz upgrade_command).
    return subprocess.Popen(upgrade_command(exe, ids), creationflags=flags)


def auto_candidates(updates: list[AppUpdate], exclude: list[str]) -> list[AppUpdate]:
    """Aplikace vhodné k automatické aktualizaci: známé ID i verze, ne vynechané uživatelem."""
    skip = {e.lower() for e in exclude or []}
    result = []
    for u in updates:
        version = (u.version or "").strip().lower()
        if not u.id_complete or u.id.lower() in skip or not version or version.startswith("<") \
                or version in ("unknown", "neznámé"):
            continue
        result.append(u)
    return result


def upgrade_quiet(items: list[AppUpdate], timeout_each: int = 900, runner=subprocess.run,
                  exe: str | None = None) -> list[tuple[AppUpdate, bool, str]]:
    """Tichá aktualizace na pozadí (bez okna). Vrací [(aplikace, úspěch, popis)]."""
    exe = exe or winget_path()
    if not exe:
        raise RuntimeError("Správce balíčků winget není nainstalován.")
    results = []
    for item in items:
        cmd = [exe, "upgrade", "--id", item.id, "--exact", "--silent", "--disable-interactivity",
               "--accept-package-agreements", "--accept-source-agreements"]
        if item.source in SOURCES:
            cmd += ["--source", item.source]
        try:
            proc = runner(cmd, capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout_each,
                          creationflags=NO_WINDOW)
        except subprocess.TimeoutExpired:
            results.append((item, False, "vypršel čas"))
            continue
        except OSError as exc:
            results.append((item, False, str(exc)))
            continue
        ok = proc.returncode == 0
        results.append((item, ok, "aktualizováno" if ok else f"chyba {proc.returncode & 0xFFFFFFFF:#x}"))
    return results
