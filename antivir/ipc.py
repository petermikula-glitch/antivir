"""Předání požadavku (např. „Skenovat Antivirem“ z Průzkumníka) běžící instanci.

Druhá instance zapíše požadavek jako soubor do data_dir/ipc a skončí; běžící
instance složku každou sekundu kontroluje. Soubory jsou jen v profilu uživatele,
takže je nemůže podstrčit jiný uživatel.
"""

from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path

from .config import data_dir

MAX_AGE = 120  # starší požadavky (např. z doby, kdy program neběžel) se zahodí


def ipc_dir() -> Path:
    path = data_dir() / "ipc"
    path.mkdir(parents=True, exist_ok=True)
    return path


def send(action: str, paths: list[str] | None = None, uri: str = "") -> Path:
    paths = [os.path.abspath(p) for p in (paths or [])]
    target = ipc_dir() / f"{action}-{time.time_ns()}-{uuid.uuid4().hex[:8]}.json"
    tmp = target.with_suffix(".tmp")
    payload = {"action": action, "paths": paths, "time": time.time()}
    if uri:
        payload["uri"] = uri[:300]
    tmp.write_text(json.dumps(payload), encoding="utf-8")
    os.replace(tmp, target)
    return target


def send_scan(paths: list[str]) -> Path:
    return send("scan", paths)


def receive() -> list[dict]:
    """Načte a smaže čekající požadavky (nejstarší první)."""
    out = []
    for f in sorted(ipc_dir().glob("*.json")):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = None
        try:
            f.unlink()
        except OSError:
            continue
        if isinstance(data, dict) and time.time() - float(data.get("time") or 0) < MAX_AGE:
            if data.get("action") == "scan" and isinstance(data.get("paths"), list):
                data["paths"] = [p for p in data["paths"] if isinstance(p, str) and os.path.exists(p)]
                out.append(data)
            elif data.get("action") == "show":
                out.append(data)
            elif data.get("action") == "uri" and isinstance(data.get("uri"), str):
                out.append(data)
    return out
