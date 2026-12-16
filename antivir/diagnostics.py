"""Diagnostický balíček: protokol, nastavení a stav programu v jednom ZIP souboru.

Hesla, klíče a tokeny se do balíčku nedostanou – z nastavení se vymažou a jejich
hodnoty se nahradí i v protokolech (např. Auth-Key je součástí adres abuse.ch).
"""

from __future__ import annotations

import json
import logging
import os
import platform
import sys
import time
import zipfile
from pathlib import Path

from . import __version__
from .config import data_dir

log = logging.getLogger(__name__)

SECRET_WORDS = ("key", "token", "secret", "password", "heslo")
REDACTED = "***"
MAX_LOG_BYTES = 3 * 1024 * 1024


def is_secret(name: str) -> bool:
    return any(w in name.lower() for w in SECRET_WORDS)


def redact_settings(data: dict) -> dict:
    """Kopie nastavení bez tajných hodnot (vyplněné nahradí ***, prázdné nechá prázdné)."""
    return {k: (REDACTED if v else v) if is_secret(k) else v for k, v in data.items()}


def secret_values(data: dict, extra: list[str] | None = None) -> list[str]:
    """Hodnoty, které nesmí být v protokolech (i dešifrované podoby)."""
    values = [str(v) for k, v in data.items() if is_secret(k) and v and isinstance(v, str)]
    values += [v for v in extra or [] if v]
    return sorted({v for v in values if len(v) >= 6}, key=len, reverse=True)


def scrub(text: str, secrets: list[str]) -> str:
    for value in secrets:
        text = text.replace(value, REDACTED)
    return text


def system_info(extra: dict | None = None) -> str:
    lines = [
        f"Antivir {__version__}",
        f"Vytvořeno: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"Systém: {platform.platform()} ({platform.machine()})",
        f"Python: {sys.version.split()[0]}{' (sestavený program)' if getattr(sys, 'frozen', False) else ''}",
    ]
    for module in ("yara", "watchdog", "psutil", "pystray", "PIL", "truststore", "send2trash"):
        try:
            mod = __import__(module)
            lines.append(f"  {module}: {getattr(mod, '__version__', getattr(mod, 'VERSION', 'ok'))}")
        except Exception as exc:  # pragma: no cover - závisí na prostředí
            lines.append(f"  {module}: chybí ({type(exc).__name__})")
    for key, value in (extra or {}).items():
        lines.append(f"{key}: {value}")
    return "\n".join(lines) + "\n"


def _tail(path: Path, limit: int = MAX_LOG_BYTES) -> str:
    with open(path, "rb") as fh:
        size = fh.seek(0, os.SEEK_END)
        fh.seek(max(0, size - limit))
        return fh.read().decode("utf-8", errors="replace")


def create(dest: Path, settings: dict, extra_info: dict | None = None, secrets: list[str] | None = None,
           base: Path | None = None) -> Path:
    """Vytvoří ZIP s diagnostikou a vrátí jeho cestu.

    `settings` = surová data nastavení, `secrets` = další citlivé hodnoty (dešifrované klíče)."""
    base = base or data_dir()
    dest = Path(dest)
    if dest.is_dir():
        dest = dest / f"Antivir-diagnostika-{time.strftime('%Y%m%d-%H%M%S')}.zip"
    hidden = secret_values(settings, secrets)
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("system.txt", system_info(extra_info))
        zf.writestr("settings.json", json.dumps(redact_settings(settings), indent=2, ensure_ascii=False))
        for name in ("antivir.log", "antivir.log.1", "events.jsonl"):
            path = base / name
            if path.is_file():
                try:
                    zf.writestr(name, scrub(_tail(path), hidden))
                except OSError as exc:
                    log.warning("Diagnostika: %s nelze přečíst: %s", name, exc)
    log.info("Diagnostika uložena do %s", dest)
    return dest
