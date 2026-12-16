"""Kontrola běžících procesů."""

from __future__ import annotations

import logging
import os
import threading
from dataclasses import dataclass
from typing import Callable

from . import winutil
from .scanner import ScanResult, Scanner

log = logging.getLogger(__name__)

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None


@dataclass
class ProcessInfo:
    pid: int
    name: str
    exe: str
    result: ScanResult | None = None
    signature: str = ""

    @property
    def is_threat(self) -> bool:
        return self.result is not None and self.result.is_threat


def list_processes() -> list[ProcessInfo]:
    if psutil is None:
        return []
    procs = []
    for p in psutil.process_iter(["pid", "name", "exe"]):
        info = p.info
        exe = info.get("exe") or ""
        if not exe:
            continue
        procs.append(ProcessInfo(info["pid"], info.get("name") or "", exe))
    procs.sort(key=lambda x: x.name.lower())
    return procs


def scan_processes(
    scanner: Scanner,
    progress: Callable[[int, int, str], None] | None = None,
    cancel: threading.Event | None = None,
    with_signatures: bool = True,
) -> list[ProcessInfo]:
    """Zkontroluje spustitelné soubory všech běžících procesů."""
    procs = list_processes()
    by_exe: dict[str, ScanResult] = {}
    unique = list(dict.fromkeys(os.path.normcase(p.exe) for p in procs))
    for i, exe in enumerate(unique):
        if cancel is not None and cancel.is_set():
            break
        if progress:
            progress(i + 1, len(unique), exe)
        by_exe[exe] = scanner.scan_file(exe)
    sigs = winutil.get_signatures(unique) if with_signatures else {}
    for p in procs:
        key = os.path.normcase(p.exe)
        p.result = by_exe.get(key)
        p.signature = winutil.signature_label(sigs.get(key))
    return procs


def terminate(pid: int) -> bool:
    if psutil is None:
        return False
    try:
        proc = psutil.Process(pid)
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except psutil.TimeoutExpired:
            proc.kill()
        return True
    except (psutil.Error, OSError) as exc:
        log.error("Proces %d nelze ukončit: %s", pid, exc)
        return False
