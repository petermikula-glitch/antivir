"""Záloha a obnovení nastavení do souboru JSON."""

from __future__ import annotations

import datetime as _dt
import json
from pathlib import Path

from . import __version__, winutil
from .config import DEFAULTS, Settings

FORMAT = "antivir-settings"
# Šifrované (DPAPI) – v záloze jsou čitelně, protože DPAPI platí jen na tomto počítači a účtu.
ENCRYPTED = {"vt_api_key", "github_token"}
SECRETS = ENCRYPTED | {"abusech_auth_key"}
# Stav programu, ne nastavení – nezálohuje se ani neobnovuje.
RUNTIME = {"vt_day", "vt_count", "security_score", "wizard_done", "skipped_version"}
# Zdroj aktualizací programu se ze zálohy nikdy nepřebírá (podvržená záloha by ho mohla přesměrovat).
LOCKED = {"update_repo"}


def _is_runtime(key: str) -> bool:
    return key in RUNTIME or key in LOCKED or key.startswith(("last_", "stats_"))


def export_data(settings: Settings, include_secrets: bool = False) -> dict:
    data = {}
    for key, value in settings.snapshot().items():
        if key not in DEFAULTS or _is_runtime(key):
            continue
        if key in SECRETS:
            if not include_secrets or not value:
                continue
            if key in ENCRYPTED:
                value = winutil.unprotect_secret(value)
                if not value:
                    continue
        data[key] = value
    return {"format": FORMAT, "version": __version__,
            "created": _dt.datetime.now().isoformat(timespec="seconds"), "settings": data}


def save(settings: Settings, path: Path, include_secrets: bool = False) -> int:
    payload = export_data(settings, include_secrets)
    Path(path).write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return len(payload["settings"])


def _valid(key: str, value) -> bool:
    default = DEFAULTS[key]
    if default is None:  # seznamy složek (None = výchozí)
        return value is None or (isinstance(value, list) and all(isinstance(v, str) for v in value))
    if isinstance(default, bool):
        return isinstance(value, bool)
    if isinstance(default, int):
        return isinstance(value, int) and not isinstance(value, bool)
    if isinstance(default, list):
        return isinstance(value, list) and all(isinstance(v, (str, int, float)) for v in value)
    return isinstance(value, type(default))


def parse(text: str) -> tuple[dict, list[str]]:
    """Ověří zálohu; vrátí (platné hodnoty, přeskočené klíče). Při neplatném souboru ValueError."""
    try:
        payload = json.loads(text)
    except ValueError as exc:
        raise ValueError("Soubor není platná záloha nastavení (poškozený JSON).") from exc
    if not isinstance(payload, dict) or payload.get("format") != FORMAT or not isinstance(payload.get("settings"),
                                                                                            dict):
        raise ValueError("Soubor není záloha nastavení Antiviru.")
    good, skipped = {}, []
    for key, value in payload["settings"].items():
        if key in DEFAULTS and not _is_runtime(key) and _valid(key, value):
            good[key] = value
        else:
            skipped.append(str(key))
    return good, skipped


def apply(settings: Settings, values: dict) -> list[str]:
    """Zapíše ověřené hodnoty; tajné klíče znovu zašifruje. Vrátí změněné klíče."""
    changed = []
    for key, value in values.items():
        if key in ENCRYPTED and value:
            value = winutil.protect_secret(value)
        elif key in ENCRYPTED or (key in SECRETS and not value):
            continue  # prázdný klíč v záloze nepřepíše uložený
        if settings.get(key) != value:
            settings.set(key, value)
            changed.append(key)
    return changed


def restore(settings: Settings, path: Path) -> tuple[list[str], list[str]]:
    values, skipped = parse(Path(path).read_text(encoding="utf-8"))
    return apply(settings, values), skipped
